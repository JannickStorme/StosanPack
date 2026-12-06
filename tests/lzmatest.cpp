// lzmatest: checks the FASM LZMA decoder and call/jmp filter of the loader stub against real data.
// Every section of every PE file given on the command line (and the whole file) is compressed exactly like
// the builder does (LZMA + BcjEncode for code), then decoded with LzmaDecode/BcjDecode from LoaderStub.obj
// and compared byte for byte.
//
//   lzmatest <file|folder>...
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <filesystem>
#include <fstream>
#include <vector>
#include "LzmaEnc.h"

extern "C" {
	// From LoaderStub.asm
	int LzmaDecode(unsigned char* dest, unsigned int destSize, const unsigned char* src, unsigned int props);
	void BcjDecode(unsigned char* data, unsigned int size, unsigned int rva);
	extern void* _VirtualAlloc;	// API pointers the stub normally resolves at start-up
	extern void* _VirtualFree;
}

static void* AllocCb(ISzAllocPtr, size_t size) { return malloc(size); }
static void FreeCb(ISzAllocPtr, void* p) { free(p); }
static const ISzAlloc g_Alloc = { AllocCb, FreeCb };

// Same as BcjEncode in PEImage.cpp
static void BcjEncode(unsigned char* d, unsigned int size, unsigned int rva)
{
	if(size < 5) return;
	for(unsigned int i = 0; i < size - 4; )
	{
		if(d[i] == 0xE8 || d[i] == 0xE9)
		{
			unsigned int v = *(unsigned int*)(d + i + 1);
			if((v >> 24) == 0x00 || (v >> 24) == 0xFF)
			{
				unsigned int t = (v + rva + i + 5) & 0x01FFFFFF;
				if(t & 0x01000000) t |= 0xFF000000;
				*(unsigned int*)(d + i + 1) = t;
			}
			i += 5;
		}
		else i++;
	}
}

static long g_blocks = 0, g_failures = 0;
static unsigned long long g_in = 0, g_out = 0;

// Round trip of one block through encoder + stub decoder
static void Check(const char* what, const unsigned char* data, unsigned int size, bool bcj, unsigned int rva)
{
	if(size == 0) return;
	std::vector<unsigned char> input(data, data + size);
	if(bcj) BcjEncode(input.data(), size, rva);

	CLzmaEncProps props;	// same settings as PEImage::PackBuffer
	LzmaEncProps_Init(&props);
	props.level = 9; props.dictSize = size < 4096 ? 4096 : size;
	props.lc = 3; props.lp = 0; props.pb = 2; props.fb = 273; props.numThreads = 1;
	SizeT packedLen = size + size / 8 + 256;
	std::vector<unsigned char> packed(packedLen);
	unsigned char encProps[LZMA_PROPS_SIZE]; SizeT propsSize = LZMA_PROPS_SIZE;
	if(LzmaEncode(packed.data(), &packedLen, input.data(), size, &props, encProps, &propsSize, 0, NULL, &g_Alloc, &g_Alloc) != SZ_OK)
		return;	// does not compress: the builder stores it as is

	std::vector<unsigned char> out(size, 0xCC);
	int rc = LzmaDecode(out.data(), size, packed.data(), encProps[0]);
	if(bcj) BcjDecode(out.data(), size, rva);

	g_blocks++; g_in += size; g_out += packedLen;
	if(rc != 0 || memcmp(out.data(), data, size) != 0)
	{
		size_t at = 0;
		while(at < size && out[at] == data[at]) at++;
		printf("FAIL %s: rc=%d, first difference at %zu of %u\n", what, rc, at, size);
		g_failures++;
	}
}

static void CheckFile(const std::filesystem::path& path)
{
	std::ifstream f(path, std::ios::binary);
	std::vector<unsigned char> file((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
	if(file.size() < 0x200 || file[0] != 'M' || file[1] != 'Z') return;
	std::string name = path.filename().string();

	Check((name + " (whole file)").c_str(), file.data(), (unsigned int)file.size(), false, 0);

	DWORD lfanew = *(DWORD*)(file.data() + 0x3C);
	if(lfanew + sizeof(IMAGE_NT_HEADERS64) > file.size()) return;
	IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(file.data() + lfanew);
	if(nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return;
	IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
	for(int i = 0; i < nt->FileHeader.NumberOfSections; i++)
	{
		DWORD raw = sec[i].PointerToRawData, size = sec[i].SizeOfRawData;
		if(size == 0 || raw + size > file.size()) continue;
		bool code = (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
		char what[128];
		sprintf_s(what, "%s %.8s", name.c_str(), (const char*)sec[i].Name);
		Check(what, file.data() + raw, size, code, sec[i].VirtualAddress);
	}
}

int main(int argc, char** argv)
{
	HMODULE k32 = GetModuleHandleA("kernel32.dll");
	_VirtualAlloc = (void*)GetProcAddress(k32, "VirtualAlloc");
	_VirtualFree = (void*)GetProcAddress(k32, "VirtualFree");

	for(int a = 1; a < argc; a++)
	{
		std::filesystem::path p(argv[a]);
		if(std::filesystem::is_directory(p))
		{
			for(auto& e : std::filesystem::directory_iterator(p))
				if(e.is_regular_file()) CheckFile(e.path());
		}
		else CheckFile(p);
	}
	printf("%ld blocks, %llu -> %llu bytes (%.1f%%), %ld failures\n", g_blocks, g_in, g_out,
		g_in ? 100.0 * g_out / g_in : 0.0, g_failures);
	return g_failures ? 1 : 0;
}
