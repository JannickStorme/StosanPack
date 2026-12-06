#pragma once

#include <windows.h>
#include <vector>

#define IT_SIZE                 0x60

// Result of PEImage::ParseFile
enum ParseResult
{
	PARSE_OK = 0,
	PARSE_CANNOT_OPEN,		// CreateFile failed: GetLastError() tells why
	PARSE_CANNOT_READ,		// empty file, or it could not be mapped
	PARSE_NOT_PE,			// no MZ / PE signature, or too small for the headers
	PARSE_NOT_X64,			// a PE, but not PE32+ (32-bit)
	PARSE_DAMAGED,			// invalid headers, or they point past the end of the file
};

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
	// Data after the last section (not counting a certificate), copied to the end of the packed file
	std::vector<BYTE> m_Overlay;
	PIMAGE_SECTION_HEADER m_lpSectionTable;

	// Raw data of sections
	PBYTE* m_lpSections;
	int m_ResourceSection;
	// Bitmask of sections that hold resource data (these are never compressed)
	LONGLONG m_ResourceDataSections;
	// The resource tree points outside the file's data, or loops: resources are left alone
	BOOL m_ResourcesDamaged;
	// End (RVA) of the resource directories, entries and names: they must all come before the resource data
	DWORD m_ResourceTreeEnd;

	// Export information
	PIMAGE_EXPORT_DIRECTORY m_lpExportDirectory;
	PCHAR m_lpExportDllName;
	PDWORD m_lpExportFunctionRvaArray;
	PCHAR* m_lpExportForewardedStringArray;
	PWORD m_lpExportOrdinalsArray;
	PDWORD m_lpExportNamesArray;
	PCHAR* m_lpExportNameStringArray;

private:
	BOOL FindResourceDataSections(DWORD dwDirRva, int depth);
	void MarkResourceSection(DWORD dwRva);
	int GetSectionIndex(DWORD dwRva);
	void EnumResources(BOOL& bCompress, DWORD dwLevel, PIMAGE_RESOURCE_DIRECTORY lpDirectory,
		std::vector<PIMAGE_RESOURCE_DATA_ENTRY>& compressEntries, std::vector<PIMAGE_RESOURCE_DATA_ENTRY>& uncompressEntries);

	// Obfuscates the ANSI string at the given Rva (the stub undoes it)
	BOOL CryptString(DWORD dwRva);
	// Compresses a buffer into PACK_HEADER + LZMA stream (new[]), NULL on failure
	PBYTE PackBuffer(PBYTE lpData, DWORD dwSize, BYTE flags, DWORD& dwOutSize);
	DWORD DWORDAlign(DWORD dwValue);
	DWORD GetHeaderSize();
	DWORD GetRawImageSize();

public:
	// Parse a PE-Image (x64)
	DWORD ParseFile(LPWSTR fileName);
	// Size of the overlay (data after the last section) that packing drops
	DWORD GetOverlaySize() const { return (DWORD)m_Overlay.size(); }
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
	// Pointer to cbSize bytes at the given Rva, NULL when they are not all in the file's data
	PBYTE GetImagePtr(DWORD dwRva, size_t cbSize = 1);
	// Pointer to the zero-terminated string at the given Rva, NULL when it does not end in the file's data
	PCHAR GetImageString(DWORD dwRva);
	// Return pointer to specified IMAGE_SECTIONHEADER
	PIMAGE_SECTION_HEADER GetSection(int SectionNo);
	// Removes all import information (FALSE: more DLLs than the stub supports, nothing changed)
	BOOL WipeImports(void);
	// Compresses the PE sections
	LONGLONG CompressPE(void);
	// Compresses Resource entries
	DWORD CompressResources(DWORD &dwResourceRva, DWORD &dwResourceSize, DWORD &dwResourceSizeCompressed);
	// Rebuilds header information from the section tables
	VOID ValidateHeader(void);
	// Writes back the PEImage to disk
	DWORD SaveFile(LPWSTR fileName);

	// Reads the exports; dwSize = size of the new .edata (0: none). FALSE when the tables are damaged
	BOOL ReadExports(DWORD& dwSize);
	void WriteExports( PBYTE lpExportStub , DWORD sectionRVA);

	// Reads the TLS template and the offsets in it that the original relocations fix. FALSE when damaged
	BOOL ReadTlsTemplate(std::vector<BYTE>& bytes, std::vector<DWORD>& relocations);

};
