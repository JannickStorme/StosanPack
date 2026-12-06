// PackEngine.cpp : command line and ProtectFile, which drives the packing.
#include "PEImage.h"
#include "LoaderStub.h"
#include <conio.h>
#include <stddef.h>
#include <stdio.h>
#include <string>
#include <vector>
#define OPTION_COMPRESS					0x00000001
#define OPTION_COMPRESS_RESOURCES		0x00000002

//
// Prototypes
//
int ProtectFile(LPWSTR lpFile, LPWSTR lpOutFile, DWORD dwOptions);

// Exit codes
#define EXIT_OK							0
#define EXIT_FAILED						1	// packing failed
#define EXIT_USAGE						2	// bad command line

// Default output name: <input without extension>_packed<extension>, next to the input
static std::wstring DefaultOutputName(const std::wstring& input)
{
	size_t slash = input.find_last_of(L"\\/");
	size_t dot = input.find_last_of(L'.');
	if(dot == std::wstring::npos || (slash != std::wstring::npos && dot < slash))
		return input + L"_packed";
	return input.substr(0, dot) + L"_packed" + input.substr(dot);
}

// Absolute form of a path (any length: GetFullPathName first tells how big the buffer must be)
static std::wstring FullPath(const std::wstring& path)
{
	DWORD size = GetFullPathName(path.c_str(), 0, NULL, NULL);
	if(size == 0)
		return path;
	std::wstring full(size, L'\0');
	DWORD length = GetFullPathName(path.c_str(), size, &full[0], NULL);
	full.resize(length < size ? length : 0);
	return full;
}

// Win32 file functions stop at MAX_PATH (260 characters) unless the path starts with \\?\ , which only works
// on an absolute path. Short paths stay as they are, so messages show what the user typed.
static std::wstring LongPathSafe(const std::wstring& path)
{
	std::wstring full = FullPath(path);
	if(full.size() < MAX_PATH - 12)						// margin: CreateFile needs room for an 8.3 name
		return path;
	if(full.compare(0, 4, L"\\\\?\\") == 0)				// already \\?\...
		return full;
	if(full.compare(0, 2, L"\\\\") == 0)				// network path \\server\share -> \\?\UNC\server\share
		return L"\\\\?\\UNC\\" + full.substr(2);
	return L"\\\\?\\" + full;
}

// The path as the user would write it: without the \\?\ prefix
static std::wstring ShownPath(LPCWSTR path)
{
	std::wstring p = path;
	if(p.compare(0, 8, L"\\\\?\\UNC\\") == 0)
		return L"\\\\" + p.substr(8);
	if(p.compare(0, 4, L"\\\\?\\") == 0)
		return p.substr(4);
	return p;
}

// Explains why ParseFile refused the input
static void PrintParseError(DWORD dwParseStatus, DWORD dwLastError, LPCWSTR lpFile)
{
	std::wstring name = ShownPath(lpFile);
	switch(dwParseStatus)
	{
	case PARSE_CANNOT_OPEN:
		{
			wchar_t reason[256] = L"";
			FormatMessage(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, dwLastError, 0,
				reason, _countof(reason), NULL);
			wprintf(L"Error: cannot open %s: %s", name.c_str(), reason[0] ? reason : L"unknown error\n");
		}
		break;
	case PARSE_CANNOT_READ:
		wprintf(L"Error: cannot read %s (empty file?).\n", name.c_str());
		break;
	case PARSE_NOT_PE:
		wprintf(L"Error: %s is not a Windows executable or DLL.\n", name.c_str());
		break;
	case PARSE_NOT_X64:
		wprintf(L"Error: %s is a 32-bit executable; only x64 (64-bit) files are supported.\n", name.c_str());
		break;
	default:
		wprintf(L"Error: %s is damaged: its headers are invalid or point past the end of the file.\n", name.c_str());
		break;
	}
}

// True when this process is alone on its console, i.e. it was started from Explorer (a file dropped on the
// exe) instead of from a command prompt. Then the window would close before the output can be read.
static bool OwnsConsole()
{
	DWORD processes[2];
	return GetConsoleProcessList(processes, 2) == 1;
}

static void PrintUsage()
{
	wprintf(L"USAGE: packengine <InputFile> [OutputFile] [Options]\n\n");
	wprintf(L"  Packs an x64 executable or DLL. Without OutputFile the result is <InputFile>_packed.<ext>\n");
	wprintf(L"  next to the input. In Explorer you can simply drop a file on packengine.exe.\n\n");
	wprintf(L"Options:\n");
	wprintf(L"  -SkipResources  Do not compress resources. By default they are compressed, except what\n");
	wprintf(L"                  Windows reads from the file itself (icons, manifest, version info,\n");
	wprintf(L"                  message tables). Use it for a DLL that other programs load as data\n");
	wprintf(L"                  (e.g. a language DLL).\n");
	wprintf(L"  --help          Show this help (also -h, -?, /?).\n\n");
	wprintf(L"Exit codes: 0 = packed, 1 = packing failed, 2 = bad command line.\n");
}

static bool IsHelpSwitch(LPCWSTR arg)
{
	return !lstrcmpi(arg, L"--help") || !lstrcmpi(arg, L"-h") ||
		!lstrcmp(arg, L"-?") || !lstrcmp(arg, L"/?");
}

static int Run(int argc, wchar_t* argv[])
{
	for(int i = 1 ; i < argc; i++)
	{
		if(IsHelpSwitch(argv[i]))
		{
			PrintUsage();
			return EXIT_OK;
		}
	}
	if(argc < 2)
	{
		PrintUsage();
		return EXIT_USAGE;
	}

	std::wstring source = argv[1];
	std::wstring destination;
	DWORD dwOptions = OPTION_COMPRESS | OPTION_COMPRESS_RESOURCES;
	for(int i = 2 ; i < argc; i++)
	{
		if(! lstrcmpi(argv[i], L"-SkipResources"))
			dwOptions &= ~OPTION_COMPRESS_RESOURCES;
		else if(argv[i][0] != '-' && destination.empty())
			destination = argv[i];
		else
		{
			wprintf(L"Invalid argument: %s\n", argv[i]);
			return EXIT_USAGE;
		}
	}
	if(destination.empty())
		destination = DefaultOutputName(source);

	// The input is still open while packing, so it cannot be overwritten
	if(_wcsicmp(FullPath(source).c_str(), FullPath(destination).c_str()) == 0)
	{
		wprintf(L"Output file must differ from the input file.\n");
		return EXIT_USAGE;
	}

	source = LongPathSafe(source);
	destination = LongPathSafe(destination);
	return ProtectFile(&source[0], &destination[0], dwOptions) == 0 ? EXIT_OK : EXIT_FAILED;
}

int wmain(int argc, wchar_t* argv[])
{
	wprintf(L"\nStosanPack - x64 compression packer\n\n");
	int result = Run(argc, argv);
	if(OwnsConsole())
	{
		wprintf(L"\nPress any key to close...");
		_getch();
	}
	return result;
}


// Base-relocation blocks for the given RVAs (ascending), each a 64-bit VA to fix (IMAGE_REL_BASED_DIR64).
// A block covers one 4 KB page: an 8-byte header (page RVA, block size) and a 2-byte entry per address
// (type in the top 4 bits, offset in the page below), padded to a DWORD with an entry of type 0.
static std::vector<BYTE> BuildRelocationBlocks(const std::vector<DWORD>& rvas)
{
	std::vector<BYTE> blocks;
	size_t blockStart = 0;		// offset of the current block in blocks
	auto header = [&]() { return (PIMAGE_BASE_RELOCATION)&blocks[blockStart]; };
	auto addWord = [&](WORD w)
	{
		blocks.push_back((BYTE)w);
		blocks.push_back((BYTE)(w >> 8));
		header()->SizeOfBlock += sizeof(WORD);
	};
	for(size_t i = 0; i < rvas.size(); i++)
	{
		DWORD dwPage = rvas[i] & ~0xFFFu;
		if(i == 0 || header()->VirtualAddress != dwPage)
		{
			if(i != 0 && header()->SizeOfBlock % 4 != 0)
				addWord(IMAGE_REL_BASED_ABSOLUTE << 12);		// padding
			blockStart = blocks.size();
			blocks.resize(blockStart + sizeof(IMAGE_BASE_RELOCATION));
			header()->VirtualAddress = dwPage;
			header()->SizeOfBlock = sizeof(IMAGE_BASE_RELOCATION);
		}
		addWord((WORD)((IMAGE_REL_BASED_DIR64 << 12) | (rvas[i] & 0xFFF)));
	}
	if(!blocks.empty() && header()->SizeOfBlock % 4 != 0)
		addWord(IMAGE_REL_BASED_ABSOLUTE << 12);
	return blocks;
}

int ProtectFile(LPWSTR lpFile, LPWSTR lpOutFile, DWORD dwOptions)
{
	PEImage* pImg = NULL;
	PBYTE lpStub = NULL;
	PBYTE lpStubAddress = NULL;
	DWORD dwStubSize = 0;
	DWORD dwParseStatus = 0;
	LONGLONG  qwOep = 0;
	int result = 1;		// 0 once the packed file is written

	try
	{	
		pImg = new PEImage();
		// Never pass a file name as the format string itself: a '%' in the name would crash wprintf
		wprintf(L"Parsing PE File: %s\n", ShownPath(lpFile).c_str());

		dwParseStatus = pImg->ParseFile(lpFile);
		if(dwParseStatus != PARSE_OK)
		{
			PrintParseError(dwParseStatus, GetLastError(), lpFile);
			delete pImg;
			return 1;
		}

		// A .NET assembly is started by the CLR, which reads its metadata straight from the image and never
		// runs the entry point: the stub would never get to decompress anything.
		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0)
		{
			wprintf(L"Error: %s is a .NET assembly; only native executables and DLLs can be packed.\n", ShownPath(lpFile).c_str());
			delete pImg;
			return 1;
		}

		if(pImg->GetOverlaySize() != 0)
		{
			// It is copied right behind the packed image. A program that looks for it there (after its last
			// section, or by searching the file) still finds it; one that stored a fixed file offset does not.
			wprintf(L"Note: %u bytes of extra data after the last section (overlay) are copied to the end of the packed\n"
				L"      file. A program that reads it at a fixed file offset (some installers) will not find it there.\n",
				pImg->GetOverlaySize());
		}

		PIMAGE_SECTION_HEADER pLastSection = 0;
		lpStubAddress = (PBYTE)goStubGet(STUB_GET_STUBADDRESS);	/*StubAddress*/
		dwStubSize = (DWORD)goStubGet(STUB_GET_STUBSIZE);		/*StubSize*/

		// Fasm code is located in the "code" section of this image.
		// That section is marked RWE to be able to write all information to the packer stub
		qwOep = pImg->NtHeader.OptionalHeader.AddressOfEntryPoint;
		goStubSet(STUB_SET_OEP, qwOep,0,0);

		// The stub becomes a new section right after the last one (AppendSection puts it there). Its own
		// RVAs and VAs are offsets in the stub plus this delta.
		pLastSection = pImg->GetSection(pImg->NtHeader.FileHeader.NumberOfSections-1);
		DWORD dwStubRva = pImg->SectionAlign(pLastSection->VirtualAddress + pLastSection->Misc.VirtualSize);
		goStubSet(STUB_SET_FIXUP_RVA, dwStubRva, 0, 0);
		goStubSet(STUB_SET_FIXUP_VA, dwStubRva + pImg->NtHeader.OptionalHeader.ImageBase, 0, 0);


		//
		// Imports
		//
		wprintf(L"Clearing imports...\n");
		if(!pImg->WipeImports())
		{
			delete pImg;
			return 1;
		}
		goStubSet(STUB_SET_IMPORTS, (LONGLONG)&pImg->Imports,0,0);

		//
		// Tls
		//
		IMAGE_TLS_DIRECTORY64 tlsOriginalDir = {0};
		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0)
		{
			PIMAGE_TLS_DIRECTORY64 dir = (PIMAGE_TLS_DIRECTORY64)pImg->GetImagePtr(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY64));
			if(dir == NULL)
			{
				wprintf(L"Error: the TLS directory is damaged (it points outside the file's data).\n");
				delete pImg;
				return 1;
			}
			memcpy(&tlsOriginalDir, dir, sizeof(tlsOriginalDir));
		}
		goStubSet(STUB_SET_TLS, (LONGLONG)&tlsOriginalDir, 0, 0);

		// Windows copies the TLS template (initial values of thread_local variables) into every thread that
		// exists when the image is loaded, before the stub runs: the loader's worker threads, and for a DLL
		// every thread of the host. The original template is still compressed then, so a copy goes into
		// .ldata right behind the stub, and the proxy directory points at it. Pointers in it get relocations
		// of their own (below), so the copy is right even when the image is loaded at another base.
		std::vector<BYTE> tlsTemplate;
		std::vector<DWORD> tlsTemplateRelocations;	// offsets in the template
		if(!pImg->ReadTlsTemplate(tlsTemplate, tlsTemplateRelocations))
		{
			wprintf(L"Error: the TLS template is damaged (it points outside the file's data).\n");
			delete pImg;
			return 1;
		}
		DWORD dwTemplateOffset = (dwStubSize + 15) & ~15u;	// in .ldata
		if(!tlsTemplate.empty())
			goStubSet(STUB_SET_TLS_TEMPLATE, pImg->NtHeader.OptionalHeader.ImageBase + dwStubRva + dwTemplateOffset, tlsTemplate.size(), 0);


		//
		// Parse the exports directory and tables
		//
		DWORD exportsSize = 0;
		if(!pImg->ReadExports(exportsSize))
		{
			wprintf(L"Error: the export table is damaged (it points outside the file's data).\n");
			delete pImg;
			return 1;
		}

		//
		// Compress PE sections
		//
		wprintf(L"Compressing sections...\n");
		LONGLONG sections = pImg->CompressPE();
		goStubSet(STUB_SET_COMPRESSED_SECTIONS, sections, 0, 0); // Preserve which sections are compressed

		//
		// Compress Resources
		//
		DWORD dwResourceRva = 0;
		DWORD dwResourceSize = 0;
		DWORD dwResourceSizeCompressed = 0;
		// Resources are only decompressed when the stub runs. A DLL without entry point (pure resources)
		// never runs: other programs load it as data, so its resources must stay as they are.
		bool bIsDll = (pImg->NtHeader.FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
		if((dwOptions & OPTION_COMPRESS_RESOURCES) == 0)
			wprintf(L"Resources not compressed (-SkipResources).\n");
		else if(bIsDll && pImg->NtHeader.OptionalHeader.AddressOfEntryPoint == 0)
			wprintf(L"Resources not compressed: resource-only DLL (no entry point), it is loaded as data.\n");
		else
		{
			wprintf(L"Compressing resources...\n");
			pImg->CompressResources(dwResourceRva, dwResourceSize, dwResourceSizeCompressed);
			if(bIsDll && dwResourceRva != 0)
				wprintf(L"Note: if other programs load this DLL as data (e.g. a language DLL), pack it with -SkipResources.\n");
		}
		goStubSet(STUB_SET_RESOURCES, dwResourceRva, dwResourceSize, dwResourceSizeCompressed);

		
		//
		// Relocations
		//
		LONGLONG relocations = 0;
		relocations = pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
		relocations <<= 32;
		relocations += pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
		goStubSet(STUB_SET_RELOCATIONS, relocations, 0, 0);
		// The stub needs the preferred base to compute the relocation delta. It cannot read it from the
		// header at runtime: Windows overwrites OptionalHeader.ImageBase with the actual load address.
		goStubSet(STUB_SET_IMAGEBASE, pImg->NtHeader.OptionalHeader.ImageBase, 0, 0);
		pImg->NtHeader.OptionalHeader.DllCharacteristics &= ~IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
		// Only advertise the image as relocatable when the original was: without original relocations the
		// stub cannot fix the code, so a load at another base must fail cleanly instead of corrupting it.
		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0)
			pImg->NtHeader.FileHeader.Characteristics &= ~(IMAGE_FILE_RELOCS_STRIPPED);
		else
			pImg->NtHeader.FileHeader.Characteristics |= IMAGE_FILE_RELOCS_STRIPPED;

		//
		// Add new section
		//
		wprintf(L"Appending new section...\n");

		// The packed image's own relocations. Windows applies them before the stub runs, so they only cover
		// what the loader itself reads: the 4 VAs of the TLS proxy directory, the first entry of its callback
		// array, and the pointers in the TLS template copy. (The original relocations are applied later, by
		// the stub.) Without a template the proxy's template VAs stay 0, and 0 must not be relocated.
		DWORD_PTR stubAddress = (DWORD_PTR)lpStubAddress;
		DWORD dwTlsProxy = (DWORD)((DWORD_PTR)goStubGet(STUB_GET_TLS_DIRECTORY) - stubAddress);
		std::vector<DWORD> relocationRvas;
		if(!tlsTemplate.empty())
		{
			relocationRvas.push_back(dwStubRva + dwTlsProxy + offsetof(IMAGE_TLS_DIRECTORY64, StartAddressOfRawData));
			relocationRvas.push_back(dwStubRva + dwTlsProxy + offsetof(IMAGE_TLS_DIRECTORY64, EndAddressOfRawData));
		}
		relocationRvas.push_back(dwStubRva + dwTlsProxy + offsetof(IMAGE_TLS_DIRECTORY64, AddressOfIndex));
		relocationRvas.push_back(dwStubRva + dwTlsProxy + offsetof(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks));
		relocationRvas.push_back(dwStubRva + (DWORD)((DWORD_PTR)goStubGet(STUB_GET_TLS_CALLBACKS) - stubAddress));
		for(DWORD dwOffset : tlsTemplateRelocations)
			relocationRvas.push_back(dwStubRva + dwTemplateOffset + dwOffset);
		std::vector<BYTE> relocationBlocks = BuildRelocationBlocks(relocationRvas);

		// .ldata: the stub, the TLS template copy, the relocation blocks
		DWORD dwRelocationOffset = (dwTemplateOffset + (DWORD)tlsTemplate.size() + 3) & ~3u;
		DWORD dwLdataSize = dwRelocationOffset + (DWORD)relocationBlocks.size();
		IMAGE_SECTION_HEADER loader = {0};
		loader.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
		memcpy(loader.Name, ".ldata", 6);
		loader.SizeOfRawData = pImg->FileAlign(dwLdataSize);
		loader.Misc.VirtualSize = pImg->SectionAlign(dwLdataSize);
		lpStub = new BYTE[loader.SizeOfRawData]();
		memcpy(lpStub, lpStubAddress, dwStubSize);
		if(!tlsTemplate.empty())
			memcpy(lpStub + dwTemplateOffset, tlsTemplate.data(), tlsTemplate.size());
		memcpy(lpStub + dwRelocationOffset, relocationBlocks.data(), relocationBlocks.size());
		pImg->AppendSection(&loader, lpStub);
		delete[] lpStub;
		lpStub = NULL;

		//
		// Append extra section if exports are present
		//
		if(exportsSize != 0)
		{
			IMAGE_SECTION_HEADER edata = {0};
			edata.Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_INITIALIZED_DATA;
			memcpy(edata.Name, ".edata", 6);
			edata.SizeOfRawData = pImg->FileAlign(exportsSize);
			edata.Misc.VirtualSize = pImg->SectionAlign(exportsSize);
			PBYTE lpExportStub = new BYTE[edata.SizeOfRawData];
			ZeroMemory(lpExportStub, edata.SizeOfRawData);
			pImg->WriteExports(lpExportStub, loader.VirtualAddress + loader.Misc.VirtualSize);
			pImg->AppendSection(&edata, lpExportStub);
			delete[] lpExportStub;

			// Adjust the data directory
			pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress  = edata.VirtualAddress;
			pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size  = exportsSize;
		}


		// 
		// Set new RVA's
		// 

		// OEP
		if((pImg->NtHeader.FileHeader.Characteristics & IMAGE_FILE_DLL) == IMAGE_FILE_DLL) // It's a DLL
			pImg->NtHeader.OptionalHeader.AddressOfEntryPoint = loader.VirtualAddress + (DWORD)goStubGet(STUB_GET_DLL_ENTRYPOINT) - (DWORD)goStubGet(STUB_GET_STUBADDRESS);	// LoaderStub
		else
			pImg->NtHeader.OptionalHeader.AddressOfEntryPoint = loader.VirtualAddress;

		// Import Directory
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = loader.VirtualAddress 
			+ (DWORD)goStubGet(STUB_GET_IMPORTTABLE)  // ImportTable
			- (DWORD)goStubGet(STUB_GET_STUBADDRESS);	// LoaderStub

		// The packed image's own relocation blocks (see above)
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = loader.VirtualAddress + dwRelocationOffset;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = (DWORD)relocationBlocks.size();

		// If there is TLS then we need to overwrite with our own proxy
		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0)
		{
			pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = loader.VirtualAddress 
				+ (DWORD)goStubGet(STUB_GET_TLS_DIRECTORY)  // Fake Tls directory
				- (DWORD)goStubGet(STUB_GET_STUBADDRESS);	// LoaderStub			
		}

		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress != 0)
			wprintf(L"Warning: File is digitally signed. Certificates needs to be remade after processing.\n");

		// The load-config directory (security cookie, Control Flow Guard tables) is read by Windows before the
		// stub runs, but it lies in a section that is now compressed: Windows would read LZMA bytes as its
		// fields, and could write the cookie into the compressed data. Without it the C runtime makes its own
		// cookie at start-up. Control Flow Guard needs those tables, so it is turned off as well.
		if((pImg->NtHeader.OptionalHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0)
			wprintf(L"Note: Control Flow Guard is turned off in the packed file.\n");
		pImg->NtHeader.OptionalHeader.DllCharacteristics &= ~IMAGE_DLLCHARACTERISTICS_GUARD_CF;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size = 0;

		// Clear image directories that are no longer needed after packing. Old-style COFF symbols (MinGW) sit in
		// the overlay, which moves: drop the pointer to them as well.
		pImg->NtHeader.FileHeader.PointerToSymbolTable = 0;
		pImg->NtHeader.FileHeader.NumberOfSymbols = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].Size = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0; 
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 0;

		wprintf(L"Saving file...\n");
		if( pImg->SaveFile(lpOutFile) !=0 )
			wprintf(L"Error: cannot write %s.\n", ShownPath(lpOutFile).c_str());
		else
		{
			wprintf(L"File successfully compressed: %s\n", ShownPath(lpOutFile).c_str());
			result = 0;
		}
	}
	catch(...)
	{
		wprintf(L"Error: unexpected failure while packing.\n");
	}
	if(lpStub != NULL)
		delete[] lpStub;

	// Cleanup
	if(pImg != NULL)
		delete pImg;
	return result;
}
