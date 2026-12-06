// PackEngine.cpp : Defines the entry point for the console application.
//
#include "stdafx.h"
#define OPTION_COMPRESS					0x00000001
#define OPTION_COMPRESS_RESOURCES		0x00000002

//
// Prototypes
//
int ProtectFile(LPTSTR lpFile, LPTSTR lpOutFile, DWORD dwOptions);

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

// True when this process is alone on its console, i.e. it was started from Explorer (a file dropped on the
// exe) instead of from a command prompt. Then the window would close before the output can be read.
static bool OwnsConsole()
{
	DWORD processes[2];
	return GetConsoleProcessList(processes, 2) == 1;
}

static void PrintUsage()
{
	_tprintf(_T("USAGE: packengine <InputFile> [OutputFile] [Options]\n\n"));
	_tprintf(_T("  Packs an x64 executable or DLL. Without OutputFile the result is <InputFile>_packed.<ext>\n"));
	_tprintf(_T("  next to the input. In Explorer you can simply drop a file on packengine.exe.\n\n"));
	_tprintf(_T("Options:\n"));
	_tprintf(_T("  -SkipResources  Do not compress resources. By default they are compressed, except what\n"));
	_tprintf(_T("                  Windows reads from the file itself (icons, manifest, version info,\n"));
	_tprintf(_T("                  message tables). Use it for a DLL that other programs load as data\n"));
	_tprintf(_T("                  (e.g. a language DLL).\n"));
	_tprintf(_T("  --help          Show this help (also -h, -?, /?).\n\n"));
	_tprintf(_T("Exit codes: 0 = packed, 1 = packing failed, 2 = bad command line.\n"));
}

static bool IsHelpSwitch(LPCTSTR arg)
{
	return !lstrcmpi(arg, TEXT("--help")) || !lstrcmpi(arg, TEXT("-h")) ||
		!lstrcmp(arg, TEXT("-?")) || !lstrcmp(arg, TEXT("/?"));
}

static int Run(int argc, _TCHAR* argv[])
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
		if(! lstrcmpi(argv[i], TEXT("-SkipResources")))
			dwOptions &= ~OPTION_COMPRESS_RESOURCES;
		else if(argv[i][0] != '-' && destination.empty())
			destination = argv[i];
		else
		{
			_tprintf(_T("Invalid argument: %s\n"), argv[i]);
			return EXIT_USAGE;
		}
	}
	if(destination.empty())
		destination = DefaultOutputName(source);

	// The input is still open while packing, so it cannot be overwritten
	TCHAR fullSource[MAX_PATH], fullDestination[MAX_PATH];
	GetFullPathName(source.c_str(), MAX_PATH, fullSource, NULL);
	GetFullPathName(destination.c_str(), MAX_PATH, fullDestination, NULL);
	if(_tcsicmp(fullSource, fullDestination) == 0)
	{
		_tprintf(_T("Output file must differ from the input file.\n"));
		return EXIT_USAGE;
	}

	return ProtectFile(&source[0], &destination[0], dwOptions) == 0 ? EXIT_OK : EXIT_FAILED;
}

int _tmain(int argc, _TCHAR* argv[])
{
	_tprintf(TEXT("\nStosanPack - x64 compression packer\n\n"));
	int result = Run(argc, argv);
	if(OwnsConsole())
	{
		_tprintf(TEXT("\nPress any key to close..."));
		_getch();
	}
	return result;
}


int ProtectFile(LPTSTR lpFile, LPTSTR lpOutFile, DWORD dwOptions)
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
		_tprintf(TEXT("Parsing PE File: "));
		_tprintf(lpFile);
		_tprintf(TEXT("\n"));

		dwParseStatus = pImg->ParseFile(lpFile);
		if(dwParseStatus != 0)
		{
			_tprintf(TEXT("Invalid PE file.\n"));
			delete pImg;
			return 1;
		}
		
		PIMAGE_SECTION_HEADER pLastSection = 0;
		DWORD dwOld = 0;
		lpStubAddress = (PBYTE)goStubGet(STUB_GET_STUBADDRESS);	/*StubAddress*/
		dwStubSize = (DWORD)goStubGet(STUB_GET_STUBSIZE);		/*StubSize*/

		// Fasm code is located in the "code" section of this image.
		// That section is marked RWE to be able to write all information to the packer stub
		qwOep = pImg->NtHeader.OptionalHeader.AddressOfEntryPoint;
		goStubSet(STUB_SET_OEP, qwOep,0,0);

		// RVA (delta) corrections
		pLastSection = pImg->GetSection(pImg->NtHeader.FileHeader.NumberOfSections-1);
		LONGLONG delta = pLastSection->VirtualAddress + pLastSection->Misc.VirtualSize;
		goStubSet(STUB_SET_FIXUP_RVA, delta, 0, 0);

		// VA (delta) corrections
		delta = pLastSection->VirtualAddress + pLastSection->Misc.VirtualSize + pImg->NtHeader.OptionalHeader.ImageBase;
		goStubSet(STUB_SET_FIXUP_VA, delta, 0, 0);


		//
		// Imports
		//
		_tprintf(TEXT("Clearing imports...\n"));
		pImg->WipeImports();
		goStubSet(STUB_SET_IMPORTS, (LONGLONG)&pImg->Imports,0,0);

		//
		// Tls
		//
		IMAGE_TLS_DIRECTORY64 tlsOriginalDir = {0};
		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0)
		{
			PIMAGE_TLS_DIRECTORY64 dir = (PIMAGE_TLS_DIRECTORY64)pImg->GetImagePtr(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
			memcpy(&tlsOriginalDir, dir, sizeof(tlsOriginalDir));
		}
		goStubSet(STUB_SET_TLS, (LONGLONG)&tlsOriginalDir, 0, 0);


		//
		// Parse the exports directory and tables
		//
		size_t exportsSize = pImg->ReadExports();

		//
		// Compress PE sections
		//
		_tprintf(TEXT("Compressing sections...\n"));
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
			_tprintf(TEXT("Resources not compressed (-SkipResources).\n"));
		else if(bIsDll && pImg->NtHeader.OptionalHeader.AddressOfEntryPoint == 0)
			_tprintf(TEXT("Resources not compressed: resource-only DLL (no entry point), it is loaded as data.\n"));
		else
		{
			_tprintf(TEXT("Compressing resources...\n"));
			pImg->CompressResources(0, dwResourceRva, dwResourceSize, dwResourceSizeCompressed);
			if(bIsDll && dwResourceRva != 0)
				_tprintf(TEXT("Note: if other programs load this DLL as data (e.g. a language DLL), pack it with -SkipResources.\n"));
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
		pImg->NtHeader.OptionalHeader.DllCharacteristics &= 0xFFBF; // Turn off IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
		// Only advertise the image as relocatable when the original was: without original relocations the
		// stub cannot fix the code, so a load at another base must fail cleanly instead of corrupting it.
		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0)
			pImg->NtHeader.FileHeader.Characteristics &= ~(IMAGE_FILE_RELOCS_STRIPPED);
		else
			pImg->NtHeader.FileHeader.Characteristics |= IMAGE_FILE_RELOCS_STRIPPED;

		//
		// Add new section
		//
		_tprintf(TEXT("Appending new section...\n"));
		IMAGE_SECTION_HEADER loader = {0};
		loader.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
		memcpy(loader.Name, ".ldata", 6);
		loader.SizeOfRawData = pImg->FileAlign(dwStubSize);
		loader.Misc.VirtualSize = pImg->SectionAlign(dwStubSize);
		lpStub = new BYTE[pImg->FileAlign(dwStubSize)];
		ZeroMemory(lpStub, pImg->FileAlign(dwStubSize));
		memcpy(lpStub, lpStubAddress, dwStubSize);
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

		// Fake relocation
		// write back fake relocation directory
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = loader.VirtualAddress 
			+ (DWORD)goStubGet(STUB_GET_RELOCATION_DIRECTORY)  // RelocationDirectory
			- (DWORD)goStubGet(STUB_GET_STUBADDRESS);	// LoaderStub
		// The stub's fake directory is a single block; its size is that block's SizeOfBlock.
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size =
			((PIMAGE_BASE_RELOCATION)goStubGet(STUB_GET_RELOCATION_DIRECTORY))->SizeOfBlock;

		// If there is TLS then we need to overwrite with our own proxy
		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0)
		{
			pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = loader.VirtualAddress 
				+ (DWORD)goStubGet(STUB_GET_TLS_DIRECTORY)  // Fake Tls directory
				- (DWORD)goStubGet(STUB_GET_STUBADDRESS);	// LoaderStub			
		}

		if(pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress != 0)
			_tprintf(TEXT("Warning: File is digitally signed. Certificates needs to be remade after processing.\n"));

		// Clear image directories that are no longer needed after packing
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].Size = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = 0;
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0; 
		pImg->NtHeader.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 0;

		_tprintf(TEXT("Saving file...\n"));
		if( pImg->SaveFile(lpOutFile) !=0 )
			_tprintf(TEXT("Error: Failure in creating destination file.\n"));
		else
		{
			_tprintf(_T("File successfully compressed: %s\n"), lpOutFile);
			result = 0;
		}
	}
	catch(...)
	{
		_tprintf(TEXT("Error: unexpected failure while packing.\n"));
	}
	if(lpStub != NULL)
		delete[] lpStub;

	// Cleanup
	if(pImg != NULL)
		delete pImg;
	return result;
}
