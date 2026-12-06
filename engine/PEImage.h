#pragma once

#define IT_SIZE                 0x60

struct IMPORT_RVA_INFO
{
	DWORD DllNameRVA;
	DWORD FirstThunk;
	DWORD OrigFirstThunk;
};

class PEImage
{
public:
	PEImage(void);
	~PEImage(void);

	IMAGE_DOS_HEADER DosHeader;
	IMAGE_NT_HEADERS64 NtHeader;
	IMPORT_RVA_INFO Imports[IT_SIZE];
	
private:
	// File Size without overlay 
	int m_FileSize;
	PIMAGE_SECTION_HEADER m_lpSectionTable;
	TCHAR m_FileName[MAX_PATH];

	// Raw data of sections
	PBYTE* m_lpSections;
	int m_ResourceSection;
	// Bitmask of sections that hold resource data (these are never compressed)
	LONGLONG m_ResourceDataSections;

	// Export information
	PIMAGE_EXPORT_DIRECTORY m_lpExportDirectory;
	PCHAR m_lpExportDllName;
	PDWORD m_lpExportFunctionRvaArray;
	PCHAR* m_lpExportForewardedStringArray;
	PWORD m_lpExportOrdinalsArray;
	PDWORD m_lpExportNamesArray;
	PCHAR* m_lpExportNameStringArray;

private:
	void FindResourceDataSections(PIMAGE_RESOURCE_DIRECTORY lpDirectory, int depth);
	int GetSectionIndex(DWORD dwRva);
	BOOL EnumResources(BOOL& bCompress, DWORD dwLevel, PIMAGE_RESOURCE_DIRECTORY lpDirectory, DWORD &dwCompressEntries, PIMAGE_RESOURCE_DATA_ENTRY *lpCompressEntries,
		DWORD &dwUnCompressEntries, PIMAGE_RESOURCE_DATA_ENTRY *lpUncompressEntries);

	// Crypts a ansi string at the given Rva
	BOOL CryptString(DWORD dwRva);
	BOOL WipeString(DWORD dwRva);
	// Compresses a buffer into PACK_HEADER + LZMA stream (new[]), NULL on failure
	PBYTE PackBuffer(PBYTE lpData, DWORD dwSize, BYTE flags, DWORD& dwOutSize);
	DWORD DWORDAlign(DWORD dwValue);
	DWORD GetHeaderSize();
	DWORD GetRawImageSize();

public:
	// Parse a PE-Image (x64)
	DWORD ParseFile(LPTSTR fileName);
	// Appends a new section at the end of the PEImage
	DWORD AppendSection(PIMAGE_SECTION_HEADER pSection, PBYTE lpData);
	// Converts an Rva to an offset
	DWORD Rva2Offset(DWORD dwRva);
	// Converts an offset to a Rva
	DWORD Offset2Rva(DWORD dwOffset);
	// Converts value to a section aligned value
	DWORD SectionAlign(DWORD dwValue);
	// Converts value to a file aligned value
	DWORD FileAlign(DWORD dwValue);
	// Retrieve pointer to the data chunck specified by the given Rva
	PBYTE GetImagePtr(DWORD dwRva);
	// Return pointer to specified IMAGE_SECTIONHEADER
	PIMAGE_SECTION_HEADER GetSection(int SectionNo);
	// Removes all import information
	BOOL WipeImports(void);
	// Compresses the PE sections
	LONGLONG CompressPE(void);
	// Compresses Resource entries
	DWORD CompressResources(DWORD dwOptions, DWORD &dwResourceRva, DWORD &dwResourceSize, DWORD &dwResourceSizeCompressed);
	// Rebuilds header information from the section tables
	VOID ValidateHeader(void);
	// Writes back the PEImage to disk
	DWORD SaveFile(LPTSTR fileName);

	// Reads the exports
	size_t ReadExports();
	void WriteExports( PBYTE lpExportStub , DWORD sectionRVA);

};
