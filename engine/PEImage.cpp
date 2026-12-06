#include "StdAfx.h"

PEImage::PEImage(void)
	: m_lpSections(NULL)
{
	m_lpSectionTable = NULL;
	m_lpSections = NULL;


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
DWORD PEImage::ParseFile(LPTSTR fileName)
{
	HANDLE hFile = INVALID_HANDLE_VALUE;
	HANDLE hMap = NULL;
	PBYTE lpFile = NULL;
	PBYTE lpFileRoot = NULL;
	DWORD dwError = 0;
	int counter = 0;
	__try
	{
		dwError++;
		hFile = CreateFile(fileName, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
		if(hFile == INVALID_HANDLE_VALUE)
			__leave;

		dwError++;
		hMap = CreateFileMapping(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
		if(hMap == NULL)
			__leave;

		dwError++;
		lpFileRoot = (PBYTE)MapViewOfFile(hMap, FILE_MAP_READ, 0,0,0);
		if(lpFileRoot== NULL)
			__leave;
		lpFile = lpFileRoot;

		dwError++;
		memcpy(&DosHeader, lpFile, sizeof(DosHeader));
		if(DosHeader.e_magic != 'ZM')
			__leave;

		dwError++;
		lpFile+= DosHeader.e_lfanew;
		memcpy(&NtHeader, lpFile, sizeof(NtHeader));
		if(NtHeader.Signature != 'EP')
			__leave;

		dwError++;
		if(NtHeader.OptionalHeader.Magic != 0x20B) // PEPlus signature
			__leave;

		dwError++;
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

		for(counter = 0; counter < NtHeader.FileHeader.NumberOfSections; counter++)
		{
			PIMAGE_SECTION_HEADER h = m_lpSectionTable+counter;

			// Make sure everything is properly aligned
			h->PointerToRawData = FileAlign(h->PointerToRawData);
			h->SizeOfRawData = FileAlign(h->SizeOfRawData);
			h->VirtualAddress = SectionAlign(h->VirtualAddress);
			h->Misc.VirtualSize = SectionAlign(h->Misc.VirtualSize);

			// Copy the entire section 
			PBYTE buf = new BYTE[h->SizeOfRawData];
			memcpy(buf, lpFileRoot+h->PointerToRawData, h->SizeOfRawData);
			m_lpSections[counter] = buf;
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
		if(m_ResourceSection != -1)
			FindResourceDataSections((PIMAGE_RESOURCE_DIRECTORY)GetImagePtr(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress), 0);

		dwError = 0;
		memcpy(m_FileName, fileName, sizeof(TCHAR) * (lstrlen(fileName)+1));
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

size_t PEImage::ReadExports()
{
	size_t size = 0;
	if(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress != 0)
	{
		// Parse the export structures
		m_lpExportDirectory = new IMAGE_EXPORT_DIRECTORY;
		memcpy(m_lpExportDirectory, GetImagePtr(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress), sizeof(IMAGE_EXPORT_DIRECTORY));
		size = sizeof(IMAGE_EXPORT_DIRECTORY);
		size += m_lpExportDirectory->NumberOfFunctions * sizeof(DWORD); // Function RVA array
		size += m_lpExportDirectory->NumberOfNames * sizeof(DWORD); // Name RVA array
		size += m_lpExportDirectory->NumberOfNames * sizeof(WORD); // Ordinal array

		size_t sizeOfNameStrings = 0;

		// Read the export dll-name
		PCHAR pName = (PCHAR)GetImagePtr(m_lpExportDirectory->Name);
		m_lpExportDllName = new CHAR[strlen(pName)+1];
		strcpy_s(m_lpExportDllName, strlen(pName)+1, pName);
		sizeOfNameStrings += strlen((char*)pName) + 1;

		// Read function-address array and forwarded strings
		m_lpExportFunctionRvaArray = new DWORD[m_lpExportDirectory->NumberOfFunctions];
		m_lpExportForewardedStringArray = new PCHAR[m_lpExportDirectory->NumberOfFunctions];
		PDWORD pFunctionsTable = (PDWORD)GetImagePtr(m_lpExportDirectory->AddressOfFunctions);
		for(unsigned int i = 0 ; i < m_lpExportDirectory->NumberOfFunctions; i++)
		{
			m_lpExportFunctionRvaArray[i] = pFunctionsTable[i];

			// Forwarded string?
			if(m_lpExportFunctionRvaArray[i] >= NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress &&
				m_lpExportFunctionRvaArray[i] <= (NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress  + 
				NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size))
			{
				PCHAR lpForwarededString = (PCHAR)GetImagePtr(m_lpExportFunctionRvaArray[i]);
				m_lpExportForewardedStringArray[i] = new CHAR[strlen(lpForwarededString)+1];
				strcpy_s(m_lpExportForewardedStringArray[i], strlen(lpForwarededString)+1, lpForwarededString);
				sizeOfNameStrings += strlen(lpForwarededString) + 1;
			}
			else
				m_lpExportForewardedStringArray[i] = NULL;
		}

		// Read ordinal array
		m_lpExportOrdinalsArray = new WORD[m_lpExportDirectory->NumberOfNames];
		PWORD pOrdinalsTable = (PWORD)GetImagePtr(m_lpExportDirectory->AddressOfNameOrdinals);
		for(UINT i = 0 ; i < m_lpExportDirectory->NumberOfNames; i++)
			m_lpExportOrdinalsArray[i] = pOrdinalsTable[i];

		// Read name-RVA's array
		m_lpExportNamesArray = new DWORD[m_lpExportDirectory->NumberOfNames];
		m_lpExportNameStringArray = new PCHAR[m_lpExportDirectory->NumberOfNames];

		PDWORD pNamesTable = (PDWORD)GetImagePtr(m_lpExportDirectory->AddressOfNames);
		for(UINT i = 0 ; i < m_lpExportDirectory->NumberOfNames; i++)
		{
			m_lpExportNamesArray[i] = pNamesTable[i];
			PCHAR lpFunctionName = (PCHAR)GetImagePtr(m_lpExportNamesArray[i]);
			sizeOfNameStrings += strlen(lpFunctionName) + 1;

			m_lpExportNameStringArray[i] = new char[strlen(lpFunctionName)+1];
			strcpy_s(m_lpExportNameStringArray[i], strlen(lpFunctionName)+1, lpFunctionName);
		}

		size += sizeOfNameStrings; // Name strings
	}
	return size;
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


// Appends a new section at the end of the PEImage
DWORD PEImage::AppendSection(PIMAGE_SECTION_HEADER pNewSect, PBYTE lpSectData)
{
	int i = 0;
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

	// Finally update member
	NtHeader.FileHeader.NumberOfSections++;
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
	int i = 0;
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
	NtHeader.OptionalHeader.SizeOfInitializedData = dwSizeOfUnInitData;
}

// Writes back the PEImage to disk
DWORD PEImage::SaveFile(LPTSTR fileName)
{
	HANDLE hFile = INVALID_HANDLE_VALUE;
	HANDLE hMap = NULL;
	PBYTE lpFileRoot = NULL;
	PBYTE lpFile = NULL;
	PIMAGE_NT_HEADERS64 lpHeader = NULL;

	DWORD dwError = 0;
	__try
	{
		DWORD dwWritten = 0;
		DeleteFile(fileName);

		dwError++;
		lpFileRoot = (PBYTE)VirtualAlloc(NULL, GetRawImageSize(), MEM_COMMIT, PAGE_READWRITE);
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

		dwError++;
		hFile = CreateFile(fileName, GENERIC_WRITE | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
		if(hFile==INVALID_HANDLE_VALUE)
			__leave;

		// Save to disk so we can update checksum
		dwError++;
		if(!WriteFile(hFile, lpFileRoot, GetRawImageSize(), &dwWritten, NULL))
			__leave;

		// CloseHandle(hFile);

		// Calculate new checksum
		dwError++;
		DWORD dwOldCheckSum;
		if(MapFileAndCheckSum(fileName, &dwOldCheckSum, &lpHeader->OptionalHeader.CheckSum) != CHECKSUM_SUCCESS)
			__leave;

		// Write again
		dwError++;
		SetFilePointer(hFile, 0, 0, FILE_BEGIN);
		if(!WriteFile(hFile, lpFileRoot, GetRawImageSize(), &dwWritten, NULL))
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

// Retrieve pointer to the data chunck specified by the given Rva
PBYTE PEImage::GetImagePtr(DWORD dwRva)
{
	PBYTE lpData = NULL;
	for(int i = 0 ; i < NtHeader.FileHeader.NumberOfSections; i++)
	{
		if(dwRva >= m_lpSectionTable[i].VirtualAddress && dwRva < m_lpSectionTable[i].VirtualAddress + m_lpSectionTable[i].Misc.VirtualSize)
		{
			lpData = m_lpSections[i] + (dwRva - m_lpSectionTable[i].VirtualAddress);
			break;
		}
	}
	return lpData;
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

// Marks every section that holds resource data in m_ResourceDataSections. Windows reads some resources
// (manifest, icons, version info) straight from the file, before the stub runs, so those sections must
// stay uncompressed. Normally that is only the resource section, but protectors sometimes put resource
// data in other sections.
void PEImage::FindResourceDataSections(PIMAGE_RESOURCE_DIRECTORY lpDirectory, int depth)
{
	if(lpDirectory == NULL || depth > 3)	// The tree is 3 levels deep (type/name/language): guards against loops
		return;

	PBYTE lpRoot = GetImagePtr(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress);
	DWORD dwEntries = lpDirectory->NumberOfIdEntries + lpDirectory->NumberOfNamedEntries;
	PIMAGE_RESOURCE_DIRECTORY_ENTRY lpEntry = (PIMAGE_RESOURCE_DIRECTORY_ENTRY)(lpDirectory + 1);

	for(DWORD i = 0 ; i < dwEntries; i++)
	{
		if(lpEntry[i].DataIsDirectory)
			FindResourceDataSections((PIMAGE_RESOURCE_DIRECTORY)(lpRoot + lpEntry[i].OffsetToDirectory), depth + 1);
		else
		{
			PIMAGE_RESOURCE_DATA_ENTRY lpData = (PIMAGE_RESOURCE_DATA_ENTRY)(lpRoot + lpEntry[i].OffsetToData);
			int section = GetSectionIndex(lpData->OffsetToData);
			if(section >= 0 && section < 64)
				m_ResourceDataSections |= (1LL << section);
		}
	}
}

// Removes all import information but stores wiped info in m_Imports
BOOL PEImage::WipeImports(void)
{
	PBYTE lpTables = NULL;
	BOOL bSuccess = FALSE;

	if(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress == 0)
		return TRUE;
	int counter = 0;
	for(counter = 0; counter < IT_SIZE; counter++)
	{
		// Backup info
		Imports[counter].DllNameRVA = 0;
		Imports[counter].OrigFirstThunk = 0;
		Imports[counter].FirstThunk = 0;
	}

	lpTables = GetImagePtr(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
	if(lpTables != NULL)
	{
		PBYTE lpTablePtr = lpTables;
		IMAGE_IMPORT_DESCRIPTOR tableEntry = {0};
		memcpy(&tableEntry, lpTablePtr, sizeof(IMAGE_IMPORT_DESCRIPTOR));
		counter = 0;
		while(tableEntry.Name != 0)
		{
			DWORD dwThunkTable = tableEntry.OriginalFirstThunk == 0 ? tableEntry.FirstThunk : tableEntry.OriginalFirstThunk;
			PLONGLONG pThunkTableEntry = (PLONGLONG)GetImagePtr(dwThunkTable);

			// Backup info
			Imports[counter].DllNameRVA = tableEntry.Name;
			Imports[counter].OrigFirstThunk = tableEntry.OriginalFirstThunk;
			Imports[counter].FirstThunk = tableEntry.FirstThunk;

			while(*pThunkTableEntry != 0)
			{
				if(*pThunkTableEntry <= IMAGE_ORDINAL_FLAG64)
				{
					DWORD dwFuntionRva = (DWORD)*pThunkTableEntry;
					dwFuntionRva += 2; // Skip hint
					CryptString(dwFuntionRva);
				}
				pThunkTableEntry++;
			}

			CryptString(tableEntry.Name);

			// Wipe directory entry
			tableEntry.Characteristics = 0;
			tableEntry.FirstThunk = 0;
			tableEntry.ForwarderChain = 0;
			tableEntry.Name = 0;
			tableEntry.OriginalFirstThunk = 0;
			tableEntry.TimeDateStamp = 0;
			memcpy(lpTablePtr, &tableEntry, sizeof(IMAGE_IMPORT_DESCRIPTOR));


			counter++;
			// TODO : Check max imports

			// Fetch next directory import
			lpTablePtr += sizeof(IMAGE_IMPORT_DESCRIPTOR);
			memcpy(&tableEntry, lpTablePtr, sizeof(IMAGE_IMPORT_DESCRIPTOR));
		}
	}
	NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0;
	NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 0;
	NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress = 0;
	NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size = 0;
	return bSuccess;
}

// Crypts a ansi string at the given Rva
BOOL PEImage::CryptString(DWORD dwRva)
{
	BOOL bSuccess = FALSE;
	__try
	{
		PBYTE lpString = GetImagePtr(dwRva);
		while(*lpString != 0)
		{
			*lpString = _rotr8(*lpString, 4);
			lpString++;
		}
		bSuccess = TRUE;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{

	}
	return bSuccess;
}

// Wipes an ansi string at the given Rva
BOOL PEImage::WipeString(DWORD dwRva)
{
	BOOL bSuccess = FALSE;
	__try
	{
		PBYTE lpString = GetImagePtr(dwRva);
		while(*lpString != 0)
		{
			*lpString = 0;
			lpString++;
		}
		bSuccess = TRUE;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{

	}
	return bSuccess;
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
		else if(i != m_ResourceSection && (m_ResourceDataSections & (1LL << i)))
		{
			printf("Skipping section %.8s (holds resource data)\n", lpName);
		}
		else if(pSect->Misc.VirtualSize == 0)
		{
			// The stub decompresses into VirtualSize bytes: without it the section cannot be restored.
			printf("Skipping section %.8s (no virtual size)\n", lpName);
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
				printf("Compressed section %.8s from %08X bytes into %08X bytes\n", lpName,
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
				printf("Section %.8s does not get smaller, stored as is\n", lpName);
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
DWORD PEImage::CompressResources(DWORD dwOptions, DWORD &dwResourceRva, DWORD &dwResourceSize, DWORD &dwResourceSizeCompressed)
{
	if(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress == 0)
		return 0;

	if(m_ResourceSection == -1)
		return 0;

	// Resource data spread over several sections is not supported here: leave it as is.
	if(m_ResourceDataSections & ~(1LL << m_ResourceSection))
	{
		printf("Resource data is spread over several sections: resources are not compressed.\n");
		return 0;
	}

	PBYTE lpResources = GetImagePtr(NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress);
	PIMAGE_RESOURCE_DIRECTORY lpDirectory = (PIMAGE_RESOURCE_DIRECTORY)lpResources;

	DWORD dwCompressEntries = 0;
	PIMAGE_RESOURCE_DATA_ENTRY lpCompressEntries[1000] = {0}; //TODO ->Dynamic Arrays
	DWORD dwUnCompressEntries = 0;
	PIMAGE_RESOURCE_DATA_ENTRY lpUncompressEntries[1000] = {0}; //TODO ->Dynamic Arrays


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
	EnumResources(bCompress, 0, lpDirectory, dwCompressEntries, lpCompressEntries, dwUnCompressEntries, lpUncompressEntries);

	DWORD dwRawDataStartRva = 0xFFFFFFFF;
	DWORD dwCompressableSize = 0;
	for(unsigned int i = 0 ; i < dwCompressEntries; i++)
	{
		if(lpCompressEntries[i]->OffsetToData < dwRawDataStartRva)
			dwRawDataStartRva = lpCompressEntries[i]->OffsetToData;

		dwCompressableSize +=  lpCompressEntries[i]->Size;
		dwCompressableSize = DWORDAlign(dwCompressableSize);
	}

	if(dwCompressableSize == 0)
		return 0; // Nothing to do

	DWORD dwUncompressableSize = 0;
	for(unsigned int i = 0 ; i < dwUnCompressEntries; i++)
	{
		if(lpUncompressEntries[i]->OffsetToData < dwRawDataStartRva)
			dwRawDataStartRva = lpUncompressEntries[i]->OffsetToData;

		dwUncompressableSize += lpUncompressEntries[i]->Size;
		dwUncompressableSize = DWORDAlign(dwUncompressableSize);
	}
	dwRawDataStartRva = DWORDAlign(dwRawDataStartRva);
	DWORD dwMetaDataSize = dwRawDataStartRva - NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
	//DWORD dwMetaDataSizeAligned = dwMetaDataSize + dwMetaDataSize % 4;

	// Create new buffer for UNCOMPRESSABLE data and copy all data to buffer
	PBYTE lpUnCompressableData = new BYTE[dwUncompressableSize];
	DWORD dwOffset = 0;
	for(unsigned int i = 0 ; i < dwUnCompressEntries; i++)
	{
		PBYTE lpEntryData = GetImagePtr(lpUncompressEntries[i]->OffsetToData);
		memcpy(lpUnCompressableData + dwOffset, lpEntryData, lpUncompressEntries[i]->Size);

		// Adjust entries
		lpUncompressEntries[i]->OffsetToData = dwRawDataStartRva + dwOffset;
		dwOffset += lpUncompressEntries[i]->Size;
		dwOffset = DWORDAlign(dwOffset);
	}	

	// Create new buffer for COMPRESSABLE data and copy all data to buffer.
	PBYTE lpCompressableData = new BYTE[dwCompressableSize];
	dwOffset = 0;
	for(unsigned int i = 0 ; i < dwCompressEntries; i++)
	{
		PBYTE lpEntryData = GetImagePtr(lpCompressEntries[i]->OffsetToData);
		memcpy(lpCompressableData + dwOffset, lpEntryData, lpCompressEntries[i]->Size);

		// Adjust entries
		lpCompressEntries[i]->OffsetToData = dwRawDataStartRva + dwUncompressableSize + dwOffset; // Eerst metadata, dan uncompressed data , en als laatse compressable data
		dwOffset += lpCompressEntries[i]->Size;
		dwOffset = DWORDAlign(dwOffset);
	}

	// PACK_HEADER + LZMA stream; the stub decompresses it in place at the same RVA
	DWORD iCompressedSize = 0;
	PBYTE lpCompressBuffer = PackBuffer(lpCompressableData, dwCompressableSize, 0, iCompressedSize);
	if(lpCompressBuffer == NULL)
		throw std::bad_alloc();	// the resource entries were already moved: cannot back out here

	// Create new section for resources
	DWORD dwNewSectionSize = FileAlign(dwMetaDataSize + dwUncompressableSize + iCompressedSize);
	PBYTE lpNewSection = new BYTE[dwNewSectionSize];
	RtlZeroMemory(lpNewSection, dwNewSectionSize);

	// Now copy everything to new buffer. Metadata + Uncompressable + Compressed
	memcpy(lpNewSection, lpResources, dwMetaDataSize);
	memcpy(lpNewSection + dwMetaDataSize, lpUnCompressableData, dwUncompressableSize);
	memcpy(lpNewSection + dwMetaDataSize + dwUncompressableSize, lpCompressBuffer, iCompressedSize);

	delete[] lpCompressBuffer;
	delete[] lpUnCompressableData;
	delete[] lpCompressableData;

	//if(dwNewSectionSize < FileAlign(m_lpSectionTable[iResourceSection].SizeOfRawData))
	{
		// Correct the image information
		PBYTE lpOldSection = m_lpSections[m_ResourceSection];
		m_lpSections[m_ResourceSection] = lpNewSection;
		delete[] lpOldSection;
		m_lpSectionTable[m_ResourceSection].SizeOfRawData = dwNewSectionSize;

		ValidateHeader();

		dwResourceRva = dwRawDataStartRva + dwUncompressableSize;
		dwResourceSize = dwCompressableSize;
		dwResourceSizeCompressed = iCompressedSize;
	}
	return 0;
}


BOOL PEImage::EnumResources(BOOL& bCompress, DWORD dwLevel, PIMAGE_RESOURCE_DIRECTORY lpDirectory, 
	DWORD &dwCompressEntries, PIMAGE_RESOURCE_DATA_ENTRY *lpCompressEntries,
	DWORD &dwUnCompressEntries, PIMAGE_RESOURCE_DATA_ENTRY *lpUncompressEntries)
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
				WORD len = *pLen;
				PWCHAR lpName = new WCHAR[len+1];
				ZeroMemory(lpName, (len+1)*2);
				memcpy(lpName, (PWCHAR)(pLen+1), len*2);
				if(wcscmp(lpName, L"REGISTRY")==0)
					bCompress = FALSE;
				else if(wcscmp(lpName, L"TYPELIB")==0)
					bCompress = FALSE;
				delete lpName;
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
			EnumResources(bCompress, dwLevel+1, lpSubDirectory, dwCompressEntries, lpCompressEntries, dwUnCompressEntries, lpUncompressEntries);
		}
		else
		{
			DWORD dwDataRva = NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress + lpEntry->OffsetToData;
			PIMAGE_RESOURCE_DATA_ENTRY lpData = (PIMAGE_RESOURCE_DATA_ENTRY)GetImagePtr(dwDataRva);

			if(bCompress)
				lpCompressEntries[dwCompressEntries++] = lpData;
			else
				lpUncompressEntries[dwUnCompressEntries++] = lpData;
		}
		lpEntry++;
	}
	return TRUE;
}

