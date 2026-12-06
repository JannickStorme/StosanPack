#include "PEImage.h"
#include "LoaderStub.h"
#include "LzmaEnc.h"
#include <imagehlp.h>
#include <stdio.h>
#include <stdlib.h>
#include <new>
#include <string>
#include <algorithm>

PEImage::PEImage(void)
	: m_lpSections(NULL)
{
	m_lpSectionTable = NULL;
	m_lpSections = NULL;
	m_ResourcesDamaged = FALSE;
	m_ResourceTreeEnd = 0;


	m_lpExportDirectory = NULL;
	m_lpExportDllName = NULL;
	m_lpExportFunctionRvaArray = NULL;
	m_lpExportForewardedStringArray = NULL;
	m_lpExportOrdinalsArray = NULL;
	m_lpExportNamesArray = NULL;
	m_lpExportNameStringArray = NULL;

	ZeroMemory(Imports, IT_SIZE * sizeof(IMPORT_RVA_INFO));
}

PEImage::~PEImage(void)
{
	if(m_lpSectionTable != NULL)
	{
		delete[] m_lpSectionTable;
		m_lpSectionTable = NULL;
	}
	if(m_lpSections != NULL)
	{	
		int counter = 0;
		for(counter = 0; counter < NtHeader.FileHeader.NumberOfSections; counter++)
		{
			delete[] m_lpSections[counter];
			m_lpSections[counter] = NULL;
		}
		delete[] m_lpSections;
		m_lpSections = NULL;
	}

	if( m_lpExportDirectory!= NULL)
	{
		delete[] m_lpExportDllName;
		m_lpExportDllName = NULL;

		delete[] m_lpExportFunctionRvaArray;
		m_lpExportFunctionRvaArray = NULL;

		delete[] m_lpExportOrdinalsArray;
		m_lpExportOrdinalsArray = NULL;

		delete[] m_lpExportNamesArray;
		m_lpExportNamesArray = NULL;

		for(UINT i = 0 ; i < m_lpExportDirectory->NumberOfNames; i++)
		{
			delete[] m_lpExportNameStringArray[i];
			m_lpExportNameStringArray[i] = NULL;
		}
		delete[] m_lpExportNameStringArray;
		m_lpExportNameStringArray = NULL;

		for(unsigned int i = 0; i < m_lpExportDirectory->NumberOfFunctions; i++)
		{
			delete[] m_lpExportForewardedStringArray[i];
			m_lpExportForewardedStringArray[i] = NULL;
		}
		delete[] m_lpExportForewardedStringArray;
		m_lpExportForewardedStringArray = NULL;

		delete m_lpExportDirectory;
		m_lpExportDirectory = NULL;
	}
}


// Parse a PE-Image (x64)
DWORD PEImage::ParseFile(LPWSTR fileName)
{
	HANDLE hFile = INVALID_HANDLE_VALUE;
	HANDLE hMap = NULL;
	PBYTE lpFile = NULL;
	PBYTE lpFileRoot = NULL;
	DWORD dwError = PARSE_CANNOT_OPEN;
	int counter = 0;
	__try
	{
		hFile = CreateFile(fileName, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
		if(hFile == INVALID_HANDLE_VALUE)
			__leave;

		// Every read below is checked against the file size, so a damaged file cannot make us read past its end
		dwError = PARSE_CANNOT_READ;
		LARGE_INTEGER liFileSize;
		if(!GetFileSizeEx(hFile, &liFileSize) || liFileSize.QuadPart == 0)
			__leave;
		size_t fileSize = (size_t)liFileSize.QuadPart;

		hMap = CreateFileMapping(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
		if(hMap == NULL)
			__leave;

		lpFileRoot = (PBYTE)MapViewOfFile(hMap, FILE_MAP_READ, 0,0,0);
		if(lpFileRoot== NULL)
			__leave;
		lpFile = lpFileRoot;

		dwError = PARSE_NOT_PE;
		if(fileSize < sizeof(DosHeader))
			__leave;
		memcpy(&DosHeader, lpFile, sizeof(DosHeader));
		if(DosHeader.e_magic != 'ZM')
			__leave;

		if(DosHeader.e_lfanew < 0 || (size_t)DosHeader.e_lfanew + sizeof(NtHeader) > fileSize)
			__leave;
		lpFile+= DosHeader.e_lfanew;
		memcpy(&NtHeader, lpFile, sizeof(NtHeader));
		if(NtHeader.Signature != 'EP')
			__leave;

		dwError = PARSE_NOT_X64;
		if(NtHeader.OptionalHeader.Magic != 0x20B) // PEPlus signature
			__leave;

		dwError = PARSE_DAMAGED;
		// Windows refuses these as well. A zero alignment would divide by zero in FileAlign/SectionAlign,
		// and without a section there is nothing to put the loader after.
		DWORD fileAlignment = NtHeader.OptionalHeader.FileAlignment;
		DWORD sectionAlignment = NtHeader.OptionalHeader.SectionAlignment;
		if(NtHeader.FileHeader.NumberOfSections == 0 ||
			fileAlignment == 0 || (fileAlignment & (fileAlignment - 1)) != 0 ||		// must be a power of two
			sectionAlignment == 0 || (sectionAlignment & (sectionAlignment - 1)) != 0)
			__leave;

		size_t sectionTableOffset = DosHeader.e_lfanew + sizeof(NtHeader.Signature) + sizeof(IMAGE_FILE_HEADER) + NtHeader.FileHeader.SizeOfOptionalHeader;
		if(sectionTableOffset + sizeof(IMAGE_SECTION_HEADER) * NtHeader.FileHeader.NumberOfSections > fileSize)
			__leave;

		m_lpSectionTable = new IMAGE_SECTION_HEADER[NtHeader.FileHeader.NumberOfSections];
		m_lpSections = new PBYTE[NtHeader.FileHeader.NumberOfSections];
		for(counter = 0; counter < NtHeader.FileHeader.NumberOfSections; counter++)
		{
			m_lpSections[counter] = NULL;
		}
		// Copy section tables
		lpFile+= NtHeader.FileHeader.SizeOfOptionalHeader + sizeof(IMAGE_FILE_HEADER) + sizeof(NtHeader.Signature);
		memcpy(m_lpSectionTable, lpFile, sizeof(IMAGE_SECTION_HEADER) * NtHeader.FileHeader.NumberOfSections);

		NtHeader.FileHeader.SizeOfOptionalHeader = 0x00F0; // Default.

		size_t rawEnd = 0;	// end of the last section's data in the file
		for(counter = 0; counter < NtHeader.FileHeader.NumberOfSections; counter++)
		{
			PIMAGE_SECTION_HEADER h = m_lpSectionTable+counter;

			// A VirtualSize of 0 means "the same as SizeOfRawData" to Windows (some linkers write it that way)
			if(h->Misc.VirtualSize == 0)
				h->Misc.VirtualSize = h->SizeOfRawData;

			// Make sure everything is properly aligned
			h->PointerToRawData = FileAlign(h->PointerToRawData);
			h->SizeOfRawData = FileAlign(h->SizeOfRawData);
			h->VirtualAddress = SectionAlign(h->VirtualAddress);
			h->Misc.VirtualSize = SectionAlign(h->Misc.VirtualSize);

			// Copy the entire section 
			// Copy the entire section. The aligned size can run past the end of the file (truncated or sloppy
			// files): copy only what is there, the rest stays zero.
			PBYTE buf = new BYTE[h->SizeOfRawData]();
			if(h->PointerToRawData < fileSize)
			{
				size_t available = fileSize - h->PointerToRawData;
				memcpy(buf, lpFileRoot+h->PointerToRawData, h->SizeOfRawData < available ? h->SizeOfRawData : available);
			}
			m_lpSections[counter] = buf;

			if(h->SizeOfRawData != 0 && (size_t)h->PointerToRawData + h->SizeOfRawData > rawEnd)
				rawEnd = (size_t)h->PointerToRawData + h->SizeOfRawData;
		}

		// Overlay: data after the last section. Installers and self-extractors keep their payload there; SaveFile
		// writes it after the packed image. A certificate is stored there too (its directory holds a file offset):
		// that one is reported separately. Only zero padding does not count.
		size_t dataEnd = fileSize;
		DWORD certOffset = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
		if(certOffset != 0 && certOffset >= rawEnd && certOffset < dataEnd)
			dataEnd = certOffset;
		for(size_t i = rawEnd; i < dataEnd; i++)
		{
			if(lpFileRoot[i] != 0)
			{
				m_Overlay.assign(lpFileRoot + rawEnd, lpFileRoot + dataEnd);
				break;
			}
		}

		// Resource stuff 
		m_ResourceSection = -1;
		if(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress != 0)
		{
			for(int i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
			{
				if(m_lpSectionTable[i].VirtualAddress == NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress)
				{
					m_ResourceSection = i;
					break;
				}
			}
		}
		m_ResourceDataSections = 0;
		m_ResourcesDamaged = FALSE;
		m_ResourceTreeEnd = 0;
		if(m_ResourceSection != -1)
			m_ResourcesDamaged = !FindResourceDataSections(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress, 0);

		dwError = PARSE_OK;
	}
	__finally
	{
		if(hFile != INVALID_HANDLE_VALUE)
			CloseHandle(hFile);
		if(hMap != NULL)
			CloseHandle(hMap);
		if(lpFileRoot != NULL)
			UnmapViewOfFile(lpFileRoot);
	}
	return dwError;
}

// Copy of a string with new[] (the destructor frees the export strings with delete[])
static PCHAR CopyString(const char* lpString)
{
	size_t length = strlen(lpString) + 1;
	PCHAR lpCopy = new CHAR[length];
	memcpy(lpCopy, lpString, length);
	return lpCopy;
}

// Reads the export directory and tables into memory (they are written again in .edata after packing).
// dwSize receives the size of the new .edata, 0 when there are no exports. FALSE when the tables point
// outside the file's data; then nothing has been read.
BOOL PEImage::ReadExports(DWORD& dwSize)
{
	dwSize = 0;
	DWORD dwExportRva = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
	DWORD dwExportSize = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
	if(dwExportRva == 0)
		return TRUE;

	// Check everything before anything is allocated: the destructor expects all arrays to exist
	PIMAGE_EXPORT_DIRECTORY lpDirectory = (PIMAGE_EXPORT_DIRECTORY)GetImagePtr(dwExportRva, sizeof(IMAGE_EXPORT_DIRECTORY));
	if(lpDirectory == NULL)
		return FALSE;
	DWORD dwFunctions = lpDirectory->NumberOfFunctions;
	DWORD dwNames = lpDirectory->NumberOfNames;
	PCHAR pName = GetImageString(lpDirectory->Name);
	// An empty table may have RVA 0: only look it up when it has entries
	PDWORD pFunctionsTable = dwFunctions ? (PDWORD)GetImagePtr(lpDirectory->AddressOfFunctions, dwFunctions * sizeof(DWORD)) : NULL;
	PWORD pOrdinalsTable = dwNames ? (PWORD)GetImagePtr(lpDirectory->AddressOfNameOrdinals, dwNames * sizeof(WORD)) : NULL;
	PDWORD pNamesTable = dwNames ? (PDWORD)GetImagePtr(lpDirectory->AddressOfNames, dwNames * sizeof(DWORD)) : NULL;
	if(pName == NULL || (dwFunctions && pFunctionsTable == NULL) || (dwNames && (pOrdinalsTable == NULL || pNamesTable == NULL)))
		return FALSE;

	// A function RVA inside the export directory is not code but a forwarder string ("OTHERDLL.Function")
	auto isForwarder = [&](DWORD dwRva) { return dwRva >= dwExportRva && dwRva < dwExportRva + dwExportSize; };
	for(DWORD i = 0; i < dwFunctions; i++)
	{
		if(isForwarder(pFunctionsTable[i]) && GetImageString(pFunctionsTable[i]) == NULL)
			return FALSE;
	}
	for(DWORD i = 0; i < dwNames; i++)
	{
		if(GetImageString(pNamesTable[i]) == NULL)
			return FALSE;
	}

	// Copy the export structures
	m_lpExportDirectory = new IMAGE_EXPORT_DIRECTORY;
	memcpy(m_lpExportDirectory, lpDirectory, sizeof(IMAGE_EXPORT_DIRECTORY));
	size_t size = sizeof(IMAGE_EXPORT_DIRECTORY);
	size += dwFunctions * sizeof(DWORD);	// Function RVA array
	size += dwNames * sizeof(DWORD);		// Name RVA array
	size += dwNames * sizeof(WORD);			// Ordinal array

	// The export dll-name
	m_lpExportDllName = CopyString(pName);
	size += strlen(pName) + 1;

	// Function-address array and forwarded strings
	m_lpExportFunctionRvaArray = new DWORD[dwFunctions];
	m_lpExportForewardedStringArray = new PCHAR[dwFunctions];
	for(DWORD i = 0 ; i < dwFunctions; i++)
	{
		m_lpExportFunctionRvaArray[i] = pFunctionsTable[i];
		m_lpExportForewardedStringArray[i] = NULL;
		if(isForwarder(pFunctionsTable[i]))
		{
			PCHAR lpForwardedString = GetImageString(pFunctionsTable[i]);
			m_lpExportForewardedStringArray[i] = CopyString(lpForwardedString);
			size += strlen(lpForwardedString) + 1;
		}
	}

	// Ordinal array
	m_lpExportOrdinalsArray = new WORD[dwNames];
	memcpy(m_lpExportOrdinalsArray, pOrdinalsTable, dwNames * sizeof(WORD));

	// Name-RVA array and the names
	m_lpExportNamesArray = new DWORD[dwNames];
	m_lpExportNameStringArray = new PCHAR[dwNames];
	for(DWORD i = 0 ; i < dwNames; i++)
	{
		m_lpExportNamesArray[i] = pNamesTable[i];
		PCHAR lpFunctionName = GetImageString(pNamesTable[i]);
		m_lpExportNameStringArray[i] = CopyString(lpFunctionName);
		size += strlen(lpFunctionName) + 1;
	}

	dwSize = (DWORD)size;	// an export directory is far below 4 GB
	return TRUE;
}


void PEImage::WriteExports( PBYTE lpExportStub , DWORD sectionRVA)
{
	DWORD offset = sizeof(IMAGE_EXPORT_DIRECTORY);

	//
	// Only the actual directory, the name rva-array and the function/forwarded string contain actual RVA's
	// These need to be recalculated for the new section
	//

	// Layout : 
	//	Directory
	//	Function RVA array
	//	Name RVA array
	//	Ordinals

	//	DLLName
	//	Names
	//	Forwarded strings

	// First the DLL-name
	offset = sizeof(IMAGE_EXPORT_DIRECTORY) + (m_lpExportDirectory->NumberOfFunctions * sizeof(DWORD)) + (m_lpExportDirectory->NumberOfNames * sizeof(DWORD)) + (m_lpExportDirectory->NumberOfNames * sizeof(WORD));
	m_lpExportDirectory->Name = sectionRVA + offset;
	memcpy(lpExportStub+offset, m_lpExportDllName, strlen(m_lpExportDllName));
	offset += (DWORD)strlen(m_lpExportDllName) + 1;

	// Now all the function names
	for(unsigned int i = 0 ; i < m_lpExportDirectory->NumberOfNames; i++)
	{
		PCHAR lpString = m_lpExportNameStringArray[i];
		memcpy(lpExportStub + offset, lpString, strlen(lpString));
		m_lpExportNamesArray[i] = sectionRVA + offset;
		offset += (DWORD)strlen(lpString) + 1;
	}

	// Now forwarded strings.
	// When we have a forwarded string we need to adjust the RVA
	for(unsigned int i = 0 ; i < m_lpExportDirectory->NumberOfFunctions; i++)
	{
		PCHAR lpString = m_lpExportForewardedStringArray[i];
		if(lpString != NULL)
		{
			// Adjust RVA
			m_lpExportFunctionRvaArray[i] = sectionRVA + offset;

			// Append string
			memcpy(lpExportStub + offset, lpString, strlen(lpString));
			offset += (DWORD)strlen(lpString) + 1;
		}
	}

	// Function RVA array
	// RVA's of the functions have been adjusted so now we can add the array itself
	offset = sizeof(IMAGE_EXPORT_DIRECTORY);
	m_lpExportDirectory->AddressOfFunctions = sectionRVA + offset;
	memcpy(lpExportStub + offset, m_lpExportFunctionRvaArray, m_lpExportDirectory->NumberOfFunctions * sizeof(DWORD));
	offset += m_lpExportDirectory->NumberOfFunctions * sizeof(DWORD);

	// Function Name array
	// Names array has been adjusted, now add it ass well to the section
	m_lpExportDirectory->AddressOfNames = sectionRVA + offset;
	memcpy(lpExportStub+offset, m_lpExportNamesArray, m_lpExportDirectory->NumberOfNames * sizeof(DWORD));

	// Function Ordinals array
	offset = sizeof(IMAGE_EXPORT_DIRECTORY) + (m_lpExportDirectory->NumberOfFunctions * sizeof(DWORD)) + (m_lpExportDirectory->NumberOfNames * sizeof(DWORD));
	m_lpExportDirectory->AddressOfNameOrdinals = sectionRVA + offset;
	memcpy(lpExportStub+offset, m_lpExportOrdinalsArray, m_lpExportDirectory->NumberOfNames * sizeof(WORD));
	offset += m_lpExportDirectory->NumberOfNames * sizeof(WORD);

	// Finally add the directory itself
	memcpy(lpExportStub, m_lpExportDirectory, sizeof(IMAGE_EXPORT_DIRECTORY));
}


// Reads the TLS template (the initial values of thread_local variables) and the offsets in it that the
// original relocations fix. Windows copies the template into every thread that exists when the image is
// loaded, before the stub runs, so the builder puts a copy where it is never compressed (see ProtectFile).
// FALSE when the TLS directory or the template points outside the file's data. No TLS, or TLS without a
// template (only callbacks): TRUE with empty results.
BOOL PEImage::ReadTlsTemplate(std::vector<BYTE>& bytes, std::vector<DWORD>& relocations)
{
	bytes.clear();
	relocations.clear();
	DWORD dwTlsRva = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
	if(dwTlsRva == 0)
		return TRUE;
	PIMAGE_TLS_DIRECTORY64 lpTls = (PIMAGE_TLS_DIRECTORY64)GetImagePtr(dwTlsRva, sizeof(IMAGE_TLS_DIRECTORY64));
	if(lpTls == NULL)
		return FALSE;
	if(lpTls->StartAddressOfRawData == 0 && lpTls->EndAddressOfRawData == 0)
		return TRUE;

	// The directory holds VAs, at the preferred base
	ULONGLONG qwBase = NtHeader.OptionalHeader.ImageBase;
	if(lpTls->StartAddressOfRawData < qwBase || lpTls->EndAddressOfRawData < lpTls->StartAddressOfRawData ||
		lpTls->EndAddressOfRawData - qwBase > 0xFFFFFFFF)
		return FALSE;
	DWORD dwStart = (DWORD)(lpTls->StartAddressOfRawData - qwBase);
	DWORD dwSize = (DWORD)(lpTls->EndAddressOfRawData - lpTls->StartAddressOfRawData);
	PBYTE lpTemplate = GetImagePtr(dwStart, dwSize);
	if(lpTemplate == NULL)
		return FALSE;
	bytes.assign(lpTemplate, lpTemplate + dwSize);

	// The template can hold pointers (a thread_local pointer with a constant initial value): find the DIR64
	// relocations inside it. A damaged block ends the walk, like it does in the stub.
	DWORD dwRelocRva = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
	DWORD dwRelocSize = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
	for(DWORD dwOffset = 0; dwRelocRva != 0 && dwOffset + sizeof(IMAGE_BASE_RELOCATION) <= dwRelocSize; )
	{
		PIMAGE_BASE_RELOCATION lpBlock = (PIMAGE_BASE_RELOCATION)GetImagePtr(dwRelocRva + dwOffset, sizeof(IMAGE_BASE_RELOCATION));
		if(lpBlock == NULL || lpBlock->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || lpBlock->SizeOfBlock > dwRelocSize - dwOffset)
			break;
		DWORD dwEntries = (lpBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
		PWORD lpEntries = (PWORD)GetImagePtr(dwRelocRva + dwOffset + sizeof(IMAGE_BASE_RELOCATION), dwEntries * sizeof(WORD));
		if(lpEntries == NULL)
			break;
		for(DWORD i = 0; i < dwEntries; i++)
		{
			DWORD dwRva = lpBlock->VirtualAddress + (lpEntries[i] & 0xFFF);
			if((lpEntries[i] >> 12) == IMAGE_REL_BASED_DIR64 && dwRva >= dwStart && dwRva - dwStart + sizeof(ULONGLONG) <= dwSize)
				relocations.push_back(dwRva - dwStart);
		}
		dwOffset += lpBlock->SizeOfBlock;
	}
	std::sort(relocations.begin(), relocations.end());
	return TRUE;
}


// Appends a new section at the end of the PEImage
DWORD PEImage::AppendSection(PIMAGE_SECTION_HEADER pNewSect, PBYTE lpSectData)
{
	PBYTE lpTemp = NULL;

	// Create 2 new arrays that will hold pointers to our sections.
	PIMAGE_SECTION_HEADER lpSectionTable = new IMAGE_SECTION_HEADER[NtHeader.FileHeader.NumberOfSections+1];
	PBYTE* lpSections = new PBYTE[NtHeader.FileHeader.NumberOfSections+1];

	// Copy existing pointers
	for(int i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
	{
		lpSectionTable[i] = m_lpSectionTable[i];
		lpSections[i] = m_lpSections[i];
	}

	// Append new one
	memcpy(lpSectionTable+NtHeader.FileHeader.NumberOfSections, pNewSect, sizeof(IMAGE_SECTION_HEADER));

	lpSectionTable[NtHeader.FileHeader.NumberOfSections].PointerToRawData = lpSectionTable[NtHeader.FileHeader.NumberOfSections-1].PointerToRawData + 
		FileAlign(lpSectionTable[NtHeader.FileHeader.NumberOfSections-1].SizeOfRawData);

	lpSectionTable[NtHeader.FileHeader.NumberOfSections].VirtualAddress = lpSectionTable[NtHeader.FileHeader.NumberOfSections-1].VirtualAddress + 
		SectionAlign(lpSectionTable[NtHeader.FileHeader.NumberOfSections-1].Misc.VirtualSize);

	lpTemp = new BYTE[pNewSect->SizeOfRawData];
	memcpy(lpTemp, lpSectData, pNewSect->SizeOfRawData);
	lpSections[NtHeader.FileHeader.NumberOfSections] = lpTemp;

	// Finally update member. The old arrays only held copies of the headers and the section pointers.
	NtHeader.FileHeader.NumberOfSections++;
	delete[] m_lpSectionTable;
	delete[] m_lpSections;
	m_lpSectionTable = lpSectionTable;
	m_lpSections = lpSections;

	ValidateHeader();

	memcpy(pNewSect, &m_lpSectionTable[NtHeader.FileHeader.NumberOfSections-1], sizeof(IMAGE_SECTION_HEADER));
	return 0;
}	

// Converts an Rva to an offset
DWORD PEImage::Rva2Offset(DWORD dwRva)
{
	DWORD dwOffset = 0;
	int i = 0;
	for(i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
	{
		if(dwRva >= m_lpSectionTable[i].VirtualAddress && dwRva < m_lpSectionTable[i].VirtualAddress + m_lpSectionTable[i].Misc.VirtualSize)
		{
			dwOffset = dwRva - m_lpSectionTable[i].VirtualAddress + m_lpSectionTable[i].PointerToRawData;
			break;
		}
	}
	return dwOffset;
}

// Converts an offset to a Rva
DWORD PEImage::Offset2Rva(DWORD dwOffset)
{
	DWORD dwRva = 0;
	int i = 0;

	for(i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
	{
		if(dwOffset >= m_lpSectionTable[i].PointerToRawData && dwOffset < m_lpSectionTable[i].PointerToRawData + m_lpSectionTable[i].SizeOfRawData)
		{
			dwRva = dwOffset - m_lpSectionTable[i].PointerToRawData + m_lpSectionTable[i].VirtualAddress;
		}
	}
	return 0;
}

// Converts value to a section aligned value
DWORD PEImage::SectionAlign(DWORD dwValue)
{
	DWORD mod = dwValue % NtHeader.OptionalHeader.SectionAlignment;
	if(mod != 0)
	{
		dwValue = dwValue - mod + NtHeader.OptionalHeader.SectionAlignment;
	}
	return dwValue;
}

// Converts value to a file aligned value
DWORD PEImage::FileAlign(DWORD dwValue)
{
	DWORD mod = dwValue % NtHeader.OptionalHeader.FileAlignment;
	if(mod != 0)
		dwValue = dwValue - mod + NtHeader.OptionalHeader.FileAlignment;
	return dwValue;
}

DWORD PEImage::DWORDAlign(DWORD dwValue)
{
	DWORD mod = dwValue % 4;
	if(mod != 0)
		dwValue = dwValue - mod + 4;
	return dwValue;
}

DWORD PEImage::GetHeaderSize() 
{
	DWORD dwSizeOfHeader = DosHeader.e_lfanew + sizeof(NtHeader) + (NtHeader.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER));
	return FileAlign(dwSizeOfHeader);
}

DWORD PEImage::GetRawImageSize()
{
	DWORD dwRawSize = GetHeaderSize();
	for(int i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
	{
		dwRawSize += FileAlign(m_lpSectionTable[i].SizeOfRawData);
	}
	return dwRawSize; 
}

// Rebuilds header information from the section table
void PEImage::ValidateHeader(void)
{
	DosHeader.e_lfanew = sizeof(DosHeader); // We don't need the 16bit dos stub
	NtHeader.OptionalHeader.SizeOfHeaders = GetHeaderSize(); 
	NtHeader.OptionalHeader.SizeOfImage = SectionAlign(NtHeader.OptionalHeader.SizeOfHeaders); 

	DWORD dwSizeOfCode = 0;
	DWORD dwSizeOfData = 0;
	DWORD dwSizeOfUnInitData = 0;
	DWORD rawData = NtHeader.OptionalHeader.SizeOfHeaders; 

	for(int i = 0; i < NtHeader.FileHeader.NumberOfSections; i++)
	{
		// Make sure raw data pointer is correct because we could have added some new sections.
		m_lpSectionTable[i].PointerToRawData = rawData;

		if((m_lpSectionTable[i].Characteristics & IMAGE_SCN_CNT_CODE) == IMAGE_SCN_CNT_CODE)
			dwSizeOfCode += FileAlign(m_lpSectionTable[i].SizeOfRawData);

		if((m_lpSectionTable[i].Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) == IMAGE_SCN_CNT_INITIALIZED_DATA)
			dwSizeOfData += FileAlign(m_lpSectionTable[i].SizeOfRawData);

		if((m_lpSectionTable[i].Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) == IMAGE_SCN_CNT_UNINITIALIZED_DATA)
			dwSizeOfUnInitData += FileAlign(m_lpSectionTable[i].SizeOfRawData);

		NtHeader.OptionalHeader.SizeOfImage += SectionAlign(m_lpSectionTable[i].Misc.VirtualSize);

		rawData += FileAlign(m_lpSectionTable[i].SizeOfRawData);
	}
	NtHeader.OptionalHeader.SizeOfCode = dwSizeOfCode;
	NtHeader.OptionalHeader.SizeOfInitializedData = dwSizeOfData;
	NtHeader.OptionalHeader.SizeOfUninitializedData = dwSizeOfUnInitData;
}

// Writes back the PEImage to disk
DWORD PEImage::SaveFile(LPWSTR fileName)
{
	HANDLE hFile = INVALID_HANDLE_VALUE;
	PBYTE lpFileRoot = NULL;
	PBYTE lpFile = NULL;
	PIMAGE_NT_HEADERS64 lpHeader = NULL;

	DWORD dwError = 0;
	__try
	{
		DWORD dwWritten = 0;
		DeleteFile(fileName);

		// The packed image, then the overlay (if any) right behind it, where "the end of the last section" is now
		DWORD dwImageSize = GetRawImageSize();
		DWORD dwFileSize = dwImageSize + (DWORD)m_Overlay.size();

		dwError++;
		lpFileRoot = (PBYTE)VirtualAlloc(NULL, dwFileSize, MEM_COMMIT, PAGE_READWRITE);
		if(lpFileRoot == NULL)
			__leave;

		dwError++;
		memcpy(lpFileRoot, &DosHeader, sizeof(DosHeader));
		lpFile = lpFileRoot + DosHeader.e_lfanew;

		memcpy(lpFile, &NtHeader, sizeof(NtHeader));
		// Save header to update the checksum
		lpHeader = (PIMAGE_NT_HEADERS64)lpFile;

		lpFile += sizeof(NtHeader);
		memcpy(lpFile, m_lpSectionTable, NtHeader.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER));

		dwError++;
		for(int i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
		{
			memcpy(lpFileRoot + m_lpSectionTable[i].PointerToRawData, m_lpSections[i] , m_lpSectionTable[i].SizeOfRawData);
		}
		if(!m_Overlay.empty())
			memcpy(lpFileRoot + dwImageSize, m_Overlay.data(), m_Overlay.size());

		dwError++;
		hFile = CreateFile(fileName, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
		if(hFile==INVALID_HANDLE_VALUE)
			__leave;

		// Checksum over the image in memory (skips the CheckSum field itself), then write it once.
		// MapFileAndCheckSum would reopen the file by name, which fails on \\?\ long paths.
		dwError++;
		DWORD dwOldCheckSum;
		if(CheckSumMappedFile(lpFileRoot, dwFileSize, &dwOldCheckSum, &lpHeader->OptionalHeader.CheckSum) == NULL)
			__leave;

		dwError++;
		if(!WriteFile(hFile, lpFileRoot, dwFileSize, &dwWritten, NULL))
			__leave;

		// Success
		dwError = 0;
	}
	__finally
	{
		if(hFile != INVALID_HANDLE_VALUE)
			CloseHandle(hFile);

		if(lpFileRoot!=NULL)
			VirtualFree(lpFileRoot, 0, MEM_RELEASE);
	}
	return dwError;
}

// Return pointer to specified IMAGE_SECTIONHEADER (Zero-based)
PIMAGE_SECTION_HEADER PEImage::GetSection(int SectionNo)
{
	if(SectionNo >= NtHeader.FileHeader.NumberOfSections)
		return NULL;
	return m_lpSectionTable+SectionNo;
}

// Pointer to cbSize bytes at the given Rva, or NULL when they do not all lie in the data read from the file.
// RVAs come from the file itself, so a damaged file can point anywhere: every caller must handle NULL.
// The zero-filled tail of a section (VirtualSize beyond SizeOfRawData) has no buffer behind it.
PBYTE PEImage::GetImagePtr(DWORD dwRva, size_t cbSize)
{
	int i = GetSectionIndex(dwRva);
	if(i < 0)
		return NULL;
	DWORD dwOffset = dwRva - m_lpSectionTable[i].VirtualAddress;
	DWORD dwBufferSize = m_lpSectionTable[i].SizeOfRawData;
	if(dwOffset > dwBufferSize || cbSize > dwBufferSize - dwOffset)
		return NULL;
	return m_lpSections[i] + dwOffset;
}

// Pointer to the zero-terminated ANSI string at the given Rva, or NULL when it does not end inside the section's data
PCHAR PEImage::GetImageString(DWORD dwRva)
{
	int i = GetSectionIndex(dwRva);
	if(i < 0)
		return NULL;
	DWORD dwOffset = dwRva - m_lpSectionTable[i].VirtualAddress;
	for(DWORD o = dwOffset; o < m_lpSectionTable[i].SizeOfRawData; o++)
	{
		if(m_lpSections[i][o] == 0)
			return (PCHAR)(m_lpSections[i] + dwOffset);
	}
	return NULL;
}

// Index of the section that contains the given Rva, or -1
int PEImage::GetSectionIndex(DWORD dwRva)
{
	for(int i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
	{
		if(dwRva >= m_lpSectionTable[i].VirtualAddress && dwRva < m_lpSectionTable[i].VirtualAddress + m_lpSectionTable[i].Misc.VirtualSize)
			return i;
	}
	return -1;
}

// Walks the resource tree and marks in m_ResourceDataSections every section that holds part of it.
// Windows reads some resources (manifest, icons, version info) straight from the file, before the stub
// runs, so those sections must stay uncompressed. Normally that is only the resource section, but
// protectors sometimes put resource data in other sections.
// Also checks the tree: FALSE when a directory, entry or name lies outside the file's data, or the tree is
// deeper than it can be (a loop). EnumResources walks the same tree and relies on this check.
BOOL PEImage::FindResourceDataSections(DWORD dwDirRva, int depth)
{
	if(depth > 3)	// The tree is 3 levels deep (type/name/language)
		return FALSE;

	DWORD dwRoot = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
	PIMAGE_RESOURCE_DIRECTORY lpDirectory = (PIMAGE_RESOURCE_DIRECTORY)GetImagePtr(dwDirRva, sizeof(IMAGE_RESOURCE_DIRECTORY));
	if(lpDirectory == NULL)
		return FALSE;
	DWORD dwEntries = lpDirectory->NumberOfIdEntries + lpDirectory->NumberOfNamedEntries;
	PIMAGE_RESOURCE_DIRECTORY_ENTRY lpEntry = (PIMAGE_RESOURCE_DIRECTORY_ENTRY)GetImagePtr(dwDirRva + sizeof(IMAGE_RESOURCE_DIRECTORY),
		dwEntries * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY));
	if(lpEntry == NULL)
		return FALSE;
	// Every part of the tree: keep its section uncompressed and remember where the tree ends
	auto treePart = [&](DWORD dwRva, DWORD dwSize)
	{
		MarkResourceSection(dwRva);
		if(dwRva + dwSize > m_ResourceTreeEnd)
			m_ResourceTreeEnd = dwRva + dwSize;
	};
	treePart(dwDirRva, (DWORD)(sizeof(IMAGE_RESOURCE_DIRECTORY) + dwEntries * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY)));

	for(DWORD i = 0 ; i < dwEntries; i++)
	{
		if(lpEntry[i].NameIsString)
		{
			// Length-prefixed UTF-16 string
			DWORD dwNameRva = dwRoot + lpEntry[i].NameOffset;
			PWORD pLen = (PWORD)GetImagePtr(dwNameRva, sizeof(WORD));
			if(pLen == NULL || GetImagePtr(dwNameRva + sizeof(WORD), *pLen * sizeof(WCHAR)) == NULL)
				return FALSE;
			treePart(dwNameRva, (DWORD)(sizeof(WORD) + *pLen * sizeof(WCHAR)));
		}

		if(lpEntry[i].DataIsDirectory)
		{
			if(!FindResourceDataSections(dwRoot + lpEntry[i].OffsetToDirectory, depth + 1))
				return FALSE;
		}
		else
		{
			DWORD dwDataEntryRva = dwRoot + lpEntry[i].OffsetToData;
			PIMAGE_RESOURCE_DATA_ENTRY lpData = (PIMAGE_RESOURCE_DATA_ENTRY)GetImagePtr(dwDataEntryRva, sizeof(IMAGE_RESOURCE_DATA_ENTRY));
			if(lpData == NULL)
				return FALSE;
			treePart(dwDataEntryRva, sizeof(IMAGE_RESOURCE_DATA_ENTRY));
			// The data itself is not checked here (CompressResources does that before it copies anything):
			// it may lie in the zero-filled part of a section, which is odd but not dangerous.
			MarkResourceSection(lpData->OffsetToData);
		}
	}
	return TRUE;
}

// Marks the section that holds the given Rva in m_ResourceDataSections
void PEImage::MarkResourceSection(DWORD dwRva)
{
	int section = GetSectionIndex(dwRva);
	if(section >= 0 && section < 64)
		m_ResourceDataSections |= (1LL << section);
}

// Removes all import information but stores wiped info in Imports, for the stub. The whole table is checked
// first, so on FALSE (damaged, or more DLLs than the stub supports) nothing has changed.
BOOL PEImage::WipeImports(void)
{
	DWORD dwImportRva = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
	if(dwImportRva == 0)
		return TRUE;
	ZeroMemory(Imports, sizeof(Imports));

	auto descriptor = [&](int index)
	{
		return (PIMAGE_IMPORT_DESCRIPTOR)GetImagePtr(dwImportRva + index * sizeof(IMAGE_IMPORT_DESCRIPTOR), sizeof(IMAGE_IMPORT_DESCRIPTOR));
	};
	auto thunk = [&](DWORD dwThunkTable, DWORD index)
	{
		return (PULONGLONG)GetImagePtr(dwThunkTable + index * sizeof(ULONGLONG), sizeof(ULONGLONG));
	};

	auto damaged = []()
	{
		wprintf(L"Error: the import table is damaged (it points outside the file's data).\n");
		return FALSE;
	};

	// Pass 1: check every descriptor, thunk and name, and count the DLLs. Imports has room for IT_SIZE
	// entries and the stub stops at the first empty one, so at most IT_SIZE - 1 DLLs fit.
	int dllCount = 0;
	for(;; dllCount++)
	{
		PIMAGE_IMPORT_DESCRIPTOR d = descriptor(dllCount);
		if(d == NULL)
			return damaged();
		if(d->Name == 0)
			break;	// end of the table
		if(dllCount >= IT_SIZE - 1)
		{
			wprintf(L"Error: the file imports from more than %d DLLs, which is more than the loader supports.\n", IT_SIZE - 1);
			return FALSE;
		}
		if(GetImageString(d->Name) == NULL)
			return damaged();

		DWORD dwThunkTable = d->OriginalFirstThunk != 0 ? d->OriginalFirstThunk : d->FirstThunk;
		for(DWORD t = 0; ; t++)
		{
			PULONGLONG pThunk = thunk(dwThunkTable, t);
			if(pThunk == NULL)
				return damaged();
			if(*pThunk == 0)
				break;	// end of this DLL's list
			// Imported by name: the thunk holds the RVA of a 2-byte hint followed by the name
			if((*pThunk & IMAGE_ORDINAL_FLAG64) == 0 && GetImageString((DWORD)*pThunk + 2) == NULL)
				return damaged();
		}
	}

	// Pass 2: remember each DLL for the stub, obfuscate its strings and wipe its descriptor
	for(int i = 0; i < dllCount; i++)
	{
		PIMAGE_IMPORT_DESCRIPTOR d = descriptor(i);
		Imports[i].DllNameRVA = d->Name;
		Imports[i].OrigFirstThunk = d->OriginalFirstThunk;
		Imports[i].FirstThunk = d->FirstThunk;

		DWORD dwThunkTable = d->OriginalFirstThunk != 0 ? d->OriginalFirstThunk : d->FirstThunk;
		for(DWORD t = 0; *thunk(dwThunkTable, t) != 0; t++)
		{
			ULONGLONG qwThunk = *thunk(dwThunkTable, t);
			if((qwThunk & IMAGE_ORDINAL_FLAG64) == 0)
				CryptString((DWORD)qwThunk + 2);	// skip the hint
		}
		CryptString(d->Name);
		ZeroMemory(d, sizeof(IMAGE_IMPORT_DESCRIPTOR));
	}

	NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0;
	NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 0;
	NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress = 0;
	NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size = 0;
	return TRUE;
}

// Obfuscates the ANSI string at the given Rva (nibble rotate; the stub's CryptString undoes it)
BOOL PEImage::CryptString(DWORD dwRva)
{
	PCHAR lpString = GetImageString(dwRva);
	if(lpString == NULL)
		return FALSE;
	for(; *lpString != 0; lpString++)
		*lpString = (CHAR)_rotr8((BYTE)*lpString, 4);
	return TRUE;
}


// Memory callbacks for the LZMA SDK encoder
static void* LzmaAlloc(ISzAllocPtr, size_t size) { return malloc(size); }
static void LzmaFree(ISzAllocPtr, void* address) { free(address); }
static const ISzAlloc g_LzmaAlloc = { LzmaAlloc, LzmaFree };

// Call/jmp filter, undone by BcjDecode in LoaderStub.asm. Every E8 (call) / E9 (jmp) carries a target
// relative to the next instruction, so calls to the same function look different everywhere. Turning
// the displacement into an absolute RVA makes them identical byte patterns, which LZMA compresses better.
// Only displacements whose top byte is 00 or FF (+/- 16 MB) are converted, with 25-bit wrap-around, so
// the conversion is exactly reversible: the decoder sees the same E8/E9 bytes and the same top bytes.
static void BcjEncode(PBYTE lpData, DWORD dwSize, DWORD dwRva)
{
	if(dwSize < 5)
		return;
	for(DWORD i = 0 ; i < dwSize - 4; )
	{
		if(lpData[i] == 0xE8 || lpData[i] == 0xE9)
		{
			DWORD value = *(DWORD*)(lpData + i + 1);
			DWORD top = value >> 24;
			if(top == 0x00 || top == 0xFF)
			{
				DWORD target = (value + dwRva + i + 5) & 0x01FFFFFF;	// rva of next instruction + displacement
				if(target & 0x01000000)
					target |= 0xFF000000;								// sign-extend bit 24
				*(DWORD*)(lpData + i + 1) = target;
			}
			i += 5;
		}
		else
			i++;
	}
}

// Compresses a buffer with LZMA into a new buffer: PACK_HEADER followed by the raw LZMA stream (no end marker,
// the decoder stops at UnpackedSize). Returns NULL on failure, e.g. when the data does not compress at all.
PBYTE PEImage::PackBuffer(PBYTE lpData, DWORD dwSize, BYTE flags, DWORD& dwOutSize)
{
	CLzmaEncProps props;
	LzmaEncProps_Init(&props);
	props.level = 9;
	props.dictSize = dwSize < (1 << 12) ? (1 << 12) : dwSize;	// the whole buffer fits in the dictionary
	props.lc = 3;												// literal context bits (decoder reads them from Props)
	props.lp = 0;
	props.pb = 2;
	props.fb = 273;												// longest matches: best ratio, slower
	props.numThreads = 1;

	SizeT destLen = dwSize + dwSize / 8 + 256;					// room for (slightly) incompressible data
	PBYTE lpOut = new BYTE[sizeof(PACK_HEADER) + destLen];
	Byte encodedProps[LZMA_PROPS_SIZE];
	SizeT propsSize = LZMA_PROPS_SIZE;

	SRes res = LzmaEncode(lpOut + sizeof(PACK_HEADER), &destLen, lpData, dwSize, &props,
		encodedProps, &propsSize, 0 /* no end marker */, NULL, &g_LzmaAlloc, &g_LzmaAlloc);
	if(res != SZ_OK)
	{
		delete[] lpOut;
		return NULL;
	}

	PACK_HEADER* pHeader = (PACK_HEADER*)lpOut;
	pHeader->UnpackedSize = dwSize;
	pHeader->PackedSize = (DWORD)destLen;
	pHeader->Props = encodedProps[0];	// lc/lp/pb; bytes 1-4 are the dictionary size, which the decoder does not need
	pHeader->Flags = flags;
	pHeader->Reserved = 0;
	dwOutSize = sizeof(PACK_HEADER) + (DWORD)destLen;
	return lpOut;
}

// Compresses the PE sections (LZMA, code sections also through the call/jmp filter)
LONGLONG PEImage::CompressPE(void)
{
	LONGLONG sections = 0;
	for(int i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
	{
		PIMAGE_SECTION_HEADER pSect = GetSection(i);
		char* lpName = (char*)pSect->Name;

		if(pSect->SizeOfRawData == 0)
		{
			// Uninitialised data (e.g. .bss): nothing on disk to compress, Windows zero-fills it.
		}
		else if(i >= 64)
		{
			// The stub gets the compressed sections as a 64-bit mask
			wprintf(L"Skipping section %.8hs (only the first 64 sections can be compressed)\n", lpName);
		}
		else if(i != m_ResourceSection && (m_ResourceDataSections & (1LL << i)))
		{
			wprintf(L"Skipping section %.8hs (holds resource data)\n", lpName);
		}
		else if(i != m_ResourceSection)
		{
			// Bytes beyond VirtualSize are never mapped, so they need not survive.
			DWORD cb = min(pSect->SizeOfRawData, pSect->Misc.VirtualSize);
			PBYTE lpInput = m_lpSections[i];
			PBYTE lpFiltered = NULL;
			BYTE flags = 0;

			if(pSect->Characteristics & IMAGE_SCN_MEM_EXECUTE)
			{
				lpFiltered = new BYTE[cb];
				memcpy(lpFiltered, lpInput, cb);
				BcjEncode(lpFiltered, cb, pSect->VirtualAddress);
				lpInput = lpFiltered;
				flags |= PACK_FLAG_BCJ;
			}

			DWORD cbOut = 0;
			PBYTE lpPacked = PackBuffer(lpInput, cb, flags, cbOut);
			delete[] lpFiltered;

			if(lpPacked != NULL && FileAlign(cbOut) < pSect->SizeOfRawData)
			{
				wprintf(L"Compressed section %.8hs from %08X bytes into %08X bytes\n", lpName,
					pSect->SizeOfRawData, FileAlign(cbOut));

				PBYTE lpNewSection = new BYTE[FileAlign(cbOut)];
				RtlZeroMemory(lpNewSection, FileAlign(cbOut));
				memcpy(lpNewSection, lpPacked, cbOut);

				delete[] m_lpSections[i];
				m_lpSections[i] = lpNewSection;
				pSect->SizeOfRawData = FileAlign(cbOut);

				sections |= (1LL << i);	// Tell the stub this section must be decompressed
			}
			else
			{
				wprintf(L"Section %.8hs does not get smaller, stored as is\n", lpName);
			}
			delete[] lpPacked;
		}
	}

	ValidateHeader();
	return sections;
}


// Compresses Resource entries
// Level 1  = Type
// Level 2 = ID
// Level 3 = Language
DWORD PEImage::CompressResources(DWORD &dwResourceRva, DWORD &dwResourceSize, DWORD &dwResourceSizeCompressed)
{
	if(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress == 0)
		return 0;

	if(m_ResourceSection == -1)
		return 0;

	if(m_ResourcesDamaged)
	{
		wprintf(L"The resource directory is damaged: resources are not compressed.\n");
		return 0;
	}

	// Resource data spread over several sections is not supported here: leave it as is.
	if(m_ResourceDataSections & ~(1LL << m_ResourceSection))
	{
		wprintf(L"Resource data is spread over several sections: resources are not compressed.\n");
		return 0;
	}

	PBYTE lpResources = GetImagePtr(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress);
	PIMAGE_RESOURCE_DIRECTORY lpDirectory = (PIMAGE_RESOURCE_DIRECTORY)lpResources;

	std::vector<PIMAGE_RESOURCE_DATA_ENTRY> lpCompressEntries;
	std::vector<PIMAGE_RESOURCE_DATA_ENTRY> lpUncompressEntries;


	//
	// Each directory contains the 32-bit Name of the entry and an offset,
	// relative to the beginning of the resource directory of the data associated
	// with this directory entry.  If the name of the entry is an actual text
	// string instead of an integer Id, then the high order bit of the name field
	// is set to one and the low order 31-bits are an offset, relative to the
	// beginning of the resource directory of the string, which is of type
	// IMAGE_RESOURCE_DIRECTORY_STRING.  Otherwise the high bit is clear and the
	// low-order 16-bits are the integer Id that identify this resource directory
	// entry. If the directory entry is yet another resource directory (i.e. a
	// subdirectory), then the high order bit of the offset field will be
	// set to indicate this.  Otherwise the high bit is clear and the offset
	// field points to a resource data entry.
	//

	BOOL bCompress = TRUE;
	EnumResources(bCompress, 0, lpDirectory, lpCompressEntries, lpUncompressEntries);
	DWORD dwCompressEntries = (DWORD)lpCompressEntries.size();
	DWORD dwUnCompressEntries = (DWORD)lpUncompressEntries.size();
	if(dwCompressEntries == 0)
		return 0; // Nothing to do

	// Nothing in the image changes until we know the result fits: until then we only read and build
	// new buffers, so every check below can simply give up and leave the resources as they are.
	DWORD dwResourceDirRva = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
	PIMAGE_SECTION_HEADER pSect = GetSection(m_ResourceSection);
	DWORD dwSectionEnd = pSect->VirtualAddress + min(pSect->SizeOfRawData, pSect->Misc.VirtualSize);

	// The data of every entry must lie in the raw data of the resource section: that is where we copy it from
	DWORD dwRawDataStartRva = 0xFFFFFFFF;
	DWORD dwCompressableSize = 0;
	DWORD dwUncompressableSize = 0;
	for(int list = 0; list < 2; list++)
	{
		std::vector<PIMAGE_RESOURCE_DATA_ENTRY>& entries = list == 0 ? lpCompressEntries : lpUncompressEntries;
		DWORD& dwTotal = list == 0 ? dwCompressableSize : dwUncompressableSize;
		for(PIMAGE_RESOURCE_DATA_ENTRY e : entries)
		{
			if(e->OffsetToData < pSect->VirtualAddress || e->OffsetToData > dwSectionEnd || e->Size > dwSectionEnd - e->OffsetToData)
			{
				wprintf(L"Resource data lies outside the resource section: resources are not compressed.\n");
				return 0;
			}
			if(e->OffsetToData < dwRawDataStartRva)
				dwRawDataStartRva = e->OffsetToData;
			dwTotal = DWORDAlign(dwTotal + e->Size);
		}
	}
	if(dwCompressableSize == 0)
		return 0; // Nothing to do

	// Layout of the new section: metadata (everything before the first data byte), uncompressed data, compressed data
	dwRawDataStartRva = DWORDAlign(dwRawDataStartRva);
	DWORD dwMetaDataSize = dwRawDataStartRva - dwResourceDirRva;

	// The whole tree (directories, entries, names) is the metadata that is copied as is, the data entries with
	// their new offsets. A part of it that lies among the data would be overwritten by the moved data.
	if(m_ResourceTreeEnd > dwRawDataStartRva)
	{
		wprintf(L"Unusual resource layout: resources are not compressed.\n");
		return 0;
	}

	// Copy the data of each entry into its buffer and remember where it goes. Read through the original
	// offsets: an entry that is listed twice must still find its data. The buffers start zero-filled, so the
	// DWORD alignment gaps hold no leftover memory (that would make the output differ from run to run).
	std::vector<BYTE> uncompressable(dwUncompressableSize);
	std::vector<DWORD> uncompressOffsets(dwUnCompressEntries);
	DWORD dwOffset = 0;
	for(DWORD i = 0 ; i < dwUnCompressEntries; i++)
	{
		memcpy(uncompressable.data() + dwOffset, GetImagePtr(lpUncompressEntries[i]->OffsetToData), lpUncompressEntries[i]->Size);
		uncompressOffsets[i] = dwOffset;
		dwOffset = DWORDAlign(dwOffset + lpUncompressEntries[i]->Size);
	}

	std::vector<BYTE> compressable(dwCompressableSize);
	std::vector<DWORD> compressOffsets(dwCompressEntries);
	dwOffset = 0;
	for(DWORD i = 0 ; i < dwCompressEntries; i++)
	{
		memcpy(compressable.data() + dwOffset, GetImagePtr(lpCompressEntries[i]->OffsetToData), lpCompressEntries[i]->Size);
		compressOffsets[i] = dwOffset;
		dwOffset = DWORDAlign(dwOffset + lpCompressEntries[i]->Size);
	}

	// PACK_HEADER + LZMA stream; the stub decompresses it in place at the same RVA
	DWORD dwCompressedSize = 0;
	PBYTE lpCompressBuffer = PackBuffer(compressable.data(), dwCompressableSize, 0, dwCompressedSize);
	if(lpCompressBuffer == NULL)
	{
		wprintf(L"Resources could not be compressed, stored as is\n");
		return 0;
	}

	// Keep the result only when it is smaller and fits in the section, in both forms: Windows maps only
	// VirtualSize bytes of the file (a longer stream would be cut off), and the stub decompresses into
	// the same VirtualSize. Already compressed data (ZIP, PNG, ...) can come out larger than it went in.
	DWORD dwPackedSize = dwMetaDataSize + dwUncompressableSize + dwCompressedSize;
	DWORD dwUnpackedSize = dwMetaDataSize + dwUncompressableSize + dwCompressableSize;
	DWORD dwNewSectionSize = FileAlign(dwPackedSize);
	if(dwNewSectionSize >= pSect->SizeOfRawData || dwPackedSize > pSect->Misc.VirtualSize || dwUnpackedSize > pSect->Misc.VirtualSize)
	{
		delete[] lpCompressBuffer;
		wprintf(L"Resources do not get smaller, stored as is\n");
		return 0;
	}

	// From here on the image changes. First point every entry at its new place; the entries are part of
	// the metadata, which is copied into the new section next.
	for(DWORD i = 0 ; i < dwUnCompressEntries; i++)
		lpUncompressEntries[i]->OffsetToData = dwRawDataStartRva + uncompressOffsets[i];
	for(DWORD i = 0 ; i < dwCompressEntries; i++)
		lpCompressEntries[i]->OffsetToData = dwRawDataStartRva + dwUncompressableSize + compressOffsets[i];

	PBYTE lpNewSection = new BYTE[dwNewSectionSize]();
	memcpy(lpNewSection, lpResources, dwMetaDataSize);
	memcpy(lpNewSection + dwMetaDataSize, uncompressable.data(), dwUncompressableSize);
	memcpy(lpNewSection + dwMetaDataSize + dwUncompressableSize, lpCompressBuffer, dwCompressedSize);
	delete[] lpCompressBuffer;

	wprintf(L"Compressed resources from %08X bytes into %08X bytes\n", pSect->SizeOfRawData, dwNewSectionSize);
	delete[] m_lpSections[m_ResourceSection];	// lpResources pointed into it
	m_lpSections[m_ResourceSection] = lpNewSection;
	pSect->SizeOfRawData = dwNewSectionSize;
	ValidateHeader();

	dwResourceRva = dwRawDataStartRva + dwUncompressableSize;
	dwResourceSize = dwCompressableSize;
	dwResourceSizeCompressed = dwCompressedSize;
	return 0;
}


// Sorts the data entries into the ones to compress and the ones to keep readable. The tree was checked by
// FindResourceDataSections (every directory, entry and name lies in the file's data, no loops), and the
// sections that hold it are never compressed, so the pointers below are valid.
void PEImage::EnumResources(BOOL& bCompress, DWORD dwLevel, PIMAGE_RESOURCE_DIRECTORY lpDirectory,
	std::vector<PIMAGE_RESOURCE_DATA_ENTRY>& compressEntries, std::vector<PIMAGE_RESOURCE_DATA_ENTRY>& uncompressEntries)
{
	DWORD dwEntries = lpDirectory->NumberOfIdEntries + lpDirectory->NumberOfNamedEntries;
	PIMAGE_RESOURCE_DIRECTORY_ENTRY lpEntry = (PIMAGE_RESOURCE_DIRECTORY_ENTRY)(lpDirectory + 1);

	for(UINT i = 0 ; i < dwEntries; i++)
	{
		//
		// Top level entries determine the type
		//
		if(dwLevel == 0)
		{
			bCompress = TRUE;
			if( lpEntry->NameIsString)
			{
				DWORD dwNameRva = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress + lpEntry->NameOffset;
				PWORD pLen = (PWORD)GetImagePtr(dwNameRva);
				std::wstring name((const wchar_t*)(pLen + 1), *pLen);	// length-prefixed, not null-terminated
				if(name == L"REGISTRY" || name == L"TYPELIB")
					bCompress = FALSE;
			}
			else
			{
				WORD wType = lpEntry->Id;
				// Windows and other programs read these straight from the file, without running the stub
				bCompress = bCompress && ((MAKEINTRESOURCE(wType) != RT_VERSION)
					&& (MAKEINTRESOURCE(wType) != RT_MANIFEST)
					&& (MAKEINTRESOURCE(wType) != RT_ICON)
					&& (MAKEINTRESOURCE(wType) != RT_GROUP_ICON)
					&& (MAKEINTRESOURCE(wType) != RT_MESSAGETABLE)	// Event Viewer reads service messages as data
					);
			}
		}

		if(lpEntry->DataIsDirectory)
		{
			DWORD dwSubDirRVA = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress + lpEntry->OffsetToDirectory;
			PIMAGE_RESOURCE_DIRECTORY lpSubDirectory = (PIMAGE_RESOURCE_DIRECTORY)GetImagePtr(dwSubDirRVA);
			EnumResources(bCompress, dwLevel+1, lpSubDirectory, compressEntries, uncompressEntries);
		}
		else
		{
			DWORD dwDataRva = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress + lpEntry->OffsetToData;
			PIMAGE_RESOURCE_DATA_ENTRY lpData = (PIMAGE_RESOURCE_DATA_ENTRY)GetImagePtr(dwDataRva);

			if(bCompress)
				compressEntries.push_back(lpData);
			else
				uncompressEntries.push_back(lpData);
		}
		lpEntry++;
	}
}

