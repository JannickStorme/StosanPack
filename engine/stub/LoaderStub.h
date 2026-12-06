#ifndef _loaderstub_h_
#define _loaderstub_h_

#ifdef __cplusplus
extern "C" {
#endif


/*************************************************************************
* Function prototypes
*************************************************************************/

void goStubSet( __int64 info, __int64 data0, __int64 data1, __int64 data2);
__int64 goStubGet( __int64 part);


// 
// Getters 
// 

#define STUB_GET_STUBSIZE				0
#define STUB_GET_STUBADDRESS			1
#define STUB_GET_IMPORTTABLE			2
#define STUB_GET_DLL_ENTRYPOINT			3
#define STUB_GET_TLS_DIRECTORY			5
#define STUB_GET_TLS_CALLBACKS			6	// Address of the proxy's TLS callback array

// 
// Setters
//

#define STUB_SET_OEP						0
#define STUB_SET_FIXUP_RVA				 	1
#define STUB_SET_FIXUP_VA					 	2
#define STUB_SET_IMPORTS				 	3
#define STUB_SET_COMPRESSED_SECTIONS		4
#define STUB_SET_RELOCATIONS			 	5
#define STUB_SET_RESOURCES				 	6
#define STUB_SET_TLS					 	7
#define STUB_SET_IMAGEBASE					8
#define STUB_SET_TLS_TEMPLATE				9	// VA and size of the TLS template copy behind the stub

//
// Header in front of every compressed block (section or resource chunk). Must match PACK_HEADER in LoaderStub.asm.
//
#pragma pack(push, 1)
typedef struct _PACK_HEADER
{
	DWORD UnpackedSize;		// Bytes after decompression
	DWORD PackedSize;		// Bytes of LZMA stream that follow this header
	BYTE  Props;			// LZMA properties byte: (pb * 5 + lp) * 9 + lc
	BYTE  Flags;			// PACK_FLAG_*
	WORD  Reserved;
} PACK_HEADER;
#pragma pack(pop)

#define PACK_FLAG_BCJ						0x01	// call/jmp filter applied before compression


#ifdef __cplusplus
}
#endif

#endif /* _loaderstub_h_ */
