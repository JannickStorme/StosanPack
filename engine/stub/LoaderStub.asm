format MS64 COFF ;on 'LoaderStub.obj'


include 'win64a.inc'
include 'macro/if.inc'	; .if/.while HLL macros (not pulled in by win64a.inc in newer FASM)
include 'struct64.inc'
include 'WinNt.inc'


;--------------------------------------------------------------------------------------------------------------
;								DEFENITIONS	
;--------------------------------------------------------------------------------------------------------------

public goStubSet
public goStubGet
; Exported only for the decoder test (tests/lzmatest.cpp); the stub itself does not need them.
public LzmaDecode
public BcjDecode
public _VirtualAlloc
public _VirtualFree


IT_SIZE equ  60h

; Exit codes Windows itself uses when an exe's import cannot be resolved
STATUS_DLL_NOT_FOUND			= 0C0000135h
STATUS_ENTRYPOINT_NOT_FOUND		= 0C0000139h


struct IMPORT_RVA_INFO
	DllNameRVA 			dd	?
	FirstThunk			dd	?	
	OrigFirstThunk		dd	?
ends

; Header in front of every compressed block (section or resource chunk). Must match PACK_HEADER in LoaderStub.h.
struct PACK_HEADER
	UnpackedSize		dd	?	; Bytes after decompression
	PackedSize			dd	?	; Bytes of LZMA stream that follow
	Props				db	?	; LZMA properties: (pb * 5 + lp) * 9 + lc
	Flags				db	?	; PACK_FLAG_*
	Reserved			dw	?
ends
PACK_FLAG_BCJ		= 1			; call/jmp filter applied before compression

; LZMA decoder: layout of the probability array, in probabilities (16-bit words).
; Tree-coded arrays are used from index 1, so an n-bit tree takes 2^n entries.
LZ_ISMATCH			= 0							; [state][posState]	12 x 16
LZ_ISREP			= LZ_ISMATCH + 12*16		; [state]
LZ_ISREPG0			= LZ_ISREP + 12
LZ_ISREPG1			= LZ_ISREPG0 + 12
LZ_ISREPG2			= LZ_ISREPG1 + 12
LZ_ISREP0LONG		= LZ_ISREPG2 + 12			; [state][posState]	12 x 16
LZ_POSSLOT			= LZ_ISREP0LONG + 12*16		; [lenState][6-bit tree]	4 x 64
LZ_SPECPOS			= LZ_POSSLOT + 4*64			; reverse trees for distance slots 4..13: 1 + 128 - 14
LZ_ALIGN			= LZ_SPECPOS + 115			; 4-bit reverse tree for the low distance bits
LZ_LENCODER			= LZ_ALIGN + 16				; length coder for matches
LZ_REPLENCODER		= LZ_LENCODER + LZ_LEN_SIZE	; length coder for rep matches
LZ_LITERAL			= LZ_REPLENCODER + LZ_LEN_SIZE	; 0x300 per literal context

; One length coder
LZ_LEN_CHOICE		= 0							; 0: length 0-7
LZ_LEN_CHOICE2		= 1							; 0: length 8-15, 1: length 16-271
LZ_LEN_LOW			= 2							; [posState][3-bit tree]	16 x 8
LZ_LEN_MID			= LZ_LEN_LOW + 16*8			; [posState][3-bit tree]	16 x 8
LZ_LEN_HIGH			= LZ_LEN_MID + 16*8			; 8-bit tree
LZ_LEN_SIZE			= LZ_LEN_HIGH + 256


section 'code' code readable executable 



LoaderStub:
	lea rax, [Not_A_Dll]
	push rax
	ret
	
LoaderDLLStub:
	cmp rdx, DLL_PROCESS_ATTACH
	je @f
		; Not the first call: the stub already ran. If it failed, the original code was never set up,
		; so do not call it (Windows still sends DLL_PROCESS_DETACH after a failed attach).
		cmp [_StubFailed], TRUE
		jne Goto_Oep
		mov eax, TRUE
		ret
	@@:
	mov [_IsDll], TRUE
	mov [_ImageBase], rcx

Not_A_Dll:
	push rcx
	push rdx
	push r8
	push r9
	PUSH RSI
	PUSH RDI
	PUSH R12
	PUSH R13
	PUSH R14
	PUSH R15
	SUB RSP, 28h	; Shadow space for 4 parameters, keeps the stack 16-byte aligned
	; Remembered for ImportFailed, which returns from here when a DLL cannot be set up
	mov [_EntryStack], rsp
	mov [_EntryFrame], rbp

	; 
	; GET SOME API's
	; 
	lea rcx, [szKernel32]
	call qword[_LoadLibraryA]
	mov qword[_KernelBase], rax

	lea rcx, [ szNTDLL]
	call qword[_LoadLibraryA]
	mov qword[_NtDllBase], rax
	
	mov rcx, [_KernelBase]
	lea rdx, [szGetModuleHandle]
	call qword[_GetProcAddress]
	mov [_GetModuleHandle], rax
	
	mov rcx, [_KernelBase]
	lea rdx, [szVirtualProtect]
	call qword[_GetProcAddress]
	mov [_VirtualProtect], rax

	mov rcx, [_KernelBase]
	lea rdx, [szGetModuleFileNameA]
	call qword[_GetProcAddress]
	mov [_GetModuleFileNameA], rax

	mov rcx, [_KernelBase]
	lea rdx, [szCreateFile]
	call qword[_GetProcAddress]
	mov [_CreateFile], rax

	mov rcx, [_KernelBase]
	lea rdx, [szGlobalAlloc]
	call qword[_GetProcAddress]
	mov [_GlobalAlloc], rax

	mov rcx, [_KernelBase]
	lea rdx, [szGlobalFree]
	call qword[_GetProcAddress]
	mov [_GlobalFree], rax

	mov rcx, [_KernelBase]
	lea rdx, [szReadFile]
	call qword[_GetProcAddress]
	mov [_ReadFile], rax

	mov rcx, [_KernelBase]
	lea rdx, [szVirtualAlloc]
	call qword[_GetProcAddress]
	mov [_VirtualAlloc], rax

	mov rcx, [_KernelBase]
	lea rdx, [szVirtualFree]
	call qword[_GetProcAddress]
	mov [_VirtualFree], rax

	mov rcx, [_KernelBase]
	lea rdx, [szGetFileSize]
	call qword[_GetProcAddress]
	mov [_GetFileSize], rax

	mov rcx, [_KernelBase]
	lea rdx, [szCloseHandle]
	call qword[_GetProcAddress]
	mov [_CloseHandle], rax



	lea rcx, [szUSER32]
	call qword[_LoadLibraryA]
	mov qword[_User32Base], rax
	
	mov rcx, [_User32Base]
	lea rdx, [szMessageBoxA]
	call qword[_GetProcAddress]
	mov [_MessageBoxA], rax

	mov rcx, [_KernelBase]
	lea rdx, [szGetLastError]
	call qword[_GetProcAddress]
	mov [_GetLastError], rax

	mov rcx, [_NtDllBase]
	lea rdx, [szSprintf]
	call qword[_GetProcAddress]
	mov [_sprintf], rax

	mov rcx, [_KernelBase]
	lea rdx, [szExitProcess]
	call qword[_GetProcAddress]
	mov [_ExitProcess], rax

	cmp [_ImageBase], 0
	jne @f
		mov rcx, 0
		call qword[_GetModuleHandle]		; Only called when we aren't in a DLL
		mov [_ImageBase], rax
	@@:
	
	; 
	; Uncompress sections and set all section writeable
	;
	mov rsi, [_ImageBase]
	mov eax, dword[rsi+IMAGE_DOS_HEADER.e_lfanew]
	add rsi, rax
	
	
	add rsi, 4	; Signature
	movzx edi, word[rsi+IMAGE_FILE_HEADER.NumberOfSections]
	movzx rax, word[rsi+IMAGE_FILE_HEADER.SizeOfOptionalHeader]
	add rsi, sizeof.IMAGE_FILE_HEADER
	; Note: do NOT take the preferred base from OptionalHeader.ImageBase here. When Windows relocates
	; the image it rewrites that field in memory to the actual base, so it would always equal _ImageBase.
	; The builder stores the preferred base in _FileImageBase instead (STUB_SET_IMAGEBASE).
	
	add rsi, rax											; Skip optional header
	mov r12, 1 
	.SectionLoop:
		
		mov ecx, dword[rsi+IMAGE_SECTION_HEADER.VirtualAddress]
		add rcx, qword[_ImageBase]
		mov edx, dword[rsi+IMAGE_SECTION_HEADER.VirtualSize]
		mov r8d, PAGE_EXECUTE_READWRITE
		lea r9, [dwOldProtect]
		call qword[_VirtualProtect]
		
		
		mov rax, qword[_CompressedSections]
		test rax, r12
		jz @f
			mov ecx, dword[rsi+IMAGE_SECTION_HEADER.VirtualAddress]
			add rcx, qword[_ImageBase]
			mov edx, dword[rsi+IMAGE_SECTION_HEADER.SizeOfRawData]
			mov r8d, dword[rsi+IMAGE_SECTION_HEADER.VirtualSize]

			fastcall UncompressSection, RCX, RDX, R8
		@@:
		add rsi, sizeof.IMAGE_SECTION_HEADER 
		shl r12, 1
		dec edi
		test edi, edi
		jnz .SectionLoop
	
	;
	; Uncompress Resources
	;
	mov eax, [ResourceRva]
	.if eax <> NULL
		;int3		
		mov rcx, NULL
		mov edx, dword [ResourceSize]
		mov R8, MEM_COMMIT
		mov R9, PAGE_READWRITE
 		call qword [_VirtualAlloc]
 		
 		.if rax <> NULL
 			mov r12, rax
 			
			mov edx, [ResourceRva] 	; Points to the PACK_HEADER of the compressed chunk
			add rdx, [_ImageBase]
			lea r8, [rdx+sizeof.PACK_HEADER]				; LZMA stream
			movzx r9d, byte [rdx+PACK_HEADER.Props]
			mov edx, [rdx+PACK_HEADER.UnpackedSize]
			fastcall LzmaDecode, r12, rdx, r8, r9
			
			mov ecx, [ResourceSize]
			mov rsi, r12
			mov edi, [ResourceRva]
			add rdi, [_ImageBase]
			rep movsb
			
			fastcall qword [_VirtualFree], r12, NULL, MEM_RELEASE
		.endif
	.endif		

	;
	; Restore relocations
	;
	mov rax, [_ImageBase]
	cmp rax, [_FileImageBase]
	je .SkipRelocations
	
	cmp [RealRelocationRva],0 
	je .SkipRelocations
		mov r14, [_ImageBase]
		sub r14, [_FileImageBase]		; Calulate delta
		
		mov esi, [RealRelocationRva]	
		add rsi, [_ImageBase]
		
		mov r12d, [RealRelocationSize]	; Total number of bytes as specified in the DataDirectory
		
		.RelocationsLoop:
			mov rdi, rsi
			mov ecx, dword[rsi+BASE_RELOCATION_BLOCK.BlockSize]
			cmp ecx, 8
			jb .SkipRelocations			; Corrupt or empty block: stop instead of looping forever
			
			sub ecx, 8
			shr ecx, 1 					; Divide by 2 to get number of relocation word's
			add rsi, 8					; Skip header
			.while ecx > 0
				mov ax, word[rsi]
				shr ax, 12
				cmp al, 10
				jne .SkipThisReloc		; Only IMAGE_REL_BASED_DIR64 (10); type 0 is padding
					mov ax, word[rsi]
					and ax, 0x0FFF	
					movzx rax, ax
					
					mov r13d, dword[rdi+BASE_RELOCATION_BLOCK.PageRva]
					add r13, [_ImageBase]
					add r13, rax
					
					mov rax, qword[r13]
					add rax, r14
					mov qword[r13], rax
					
				.SkipThisReloc:
				dec ecx
				add rsi, 2
			.endw
			
			mov eax, dword[rdi+BASE_RELOCATION_BLOCK.BlockSize]
			sub r12d, eax
			jg .RelocationsLoop			; Stop when <= 0, also if Size has trailing padding
			
	.SkipRelocations:

	; The stub's copy of the original TLS directory holds VAs for the preferred base: move them along.
	mov rax, [_ImageBase]
	sub rax, [_FileImageBase]
	.if rax <> 0
		lea rcx, [tls_original]
		mov edx, 4					; StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex, AddressOfCallBacks
		.RelocTlsLoop:
			cmp qword[rcx], 0
			je @f
				add qword[rcx], rax
			@@:
			add rcx, 8
			dec edx
			jnz .RelocTlsLoop
	.endif

	;
	; Rebuild Imports
	;
	lea RSI, [OrigImportTable]
	NextImport:
		cmp dword[RSI], 0
		je  EndOfImports
		
		mov eax, dword[RSI+IMPORT_RVA_INFO.DllNameRVA]
		add rax, [_ImageBase]

		mov rcx, rax
		call CryptString

		mov rcx, rax
		mov edx, [RSI+IMPORT_RVA_INFO.OrigFirstThunk] 
		mov r8d, [RSI+IMPORT_RVA_INFO.FirstThunk]
		fastcall RebuildImportEntries, rcx, rdx, r8
		
		ADD RSI, sizeof.IMPORT_RVA_INFO
		jmp NextImport
	EndOfImports:
	
	; 
	; TLS Initialisation
	; 
	; The loader wrote the TLS index into our proxy (tlsIndex), but the original code reads it from its
	; own variable (AddressOfIndex, e.g. _tls_index). Copy it over; matters whenever the index is not 0.
	mov rcx, [tls_original.AddressOfIndex]
	.if rcx <> NULL
		mov eax, dword [tlsIndex]
		mov dword [rcx], eax
	.endif

	cmp qword [tls_original.StartAddressOfRawData], 0
	je NoTls
		; Copy uncompressed TLS data back to correct place in TlsData
		mov eax, 0x58
		mov rax, [gs:rax]	
		mov rcx, [tlsIndex]
		mov rdi, qword [rax+rcx*8]
		mov rsi, [tls_original.StartAddressOfRawData]
		mov rcx, [tls_original.EndAddressOfRawData]
		sub rcx, rsi
		rep movsb
	NoTls:

	; The loader called our proxy TLS callback (DLL_PROCESS_ATTACH) while the image was still packed,
	; so it was only remembered. Everything is restored now: forward it, and from here on forward directly.
	mov [safe_to_callback_tls], TRUE
	cmp [delayed_tls_callback], TRUE
	jne @f
		mov [delayed_tls_callback], 0
		fastcall myTlsCallback, [tlsDllHandle], [tlsReason], [tlsReserved]
	@@:

	;	
	; Correct stack + Jmp Oep
	;
	ADD RSP, 28h
	POP R15
	POP R14
	POP R13
	POP R12
	POP RDI
	POp RSI
	pop r9
	pop r8
	pop rdx
	pop rcx
	;int3
Goto_Oep:	
	mov rax, [_OrgEntryPoint]
	.if rax <> NULL
		add rax, [_ImageBase]
		jmp rax
	.else
		mov rax, TRUE
		ret
	.endif

proc SafeLoadLibraryA lpDllName
	mov [lpDllName], rcx
	
	sub rsp,20h
	call qword[_LoadLibraryA]
	add rsp,20h

	.if rax <> NULL
		ret
	.endif
	
	cmp [_IsDll], TRUE			; A DLL fails quietly, like Windows does for a missing dependency
	je @f
		fastcall [_GetLastError]

		lea rcx, [szBuffer]
		lea rdx, [szLoadLibraryError]
		mov r8, [lpDllName]
		fastcall [_sprintf], rcx, rdx, r8, rax

		lea rdx, [szBuffer]
		lea r8, [szStosanPack]
		fastcall [_MessageBoxA], NULL, rdx, r8, 0x00000010
	@@:
	mov ecx, STATUS_DLL_NOT_FOUND
	jmp ImportFailed
endp


proc SafeGetProcAddress hModule, lpApiName
	local dwLastError:DWORD
	local szFileName[256]:BYTE
	
	mov [hModule], rcx
	mov [lpApiName], rdx
	
	fastcall qword [_GetProcAddress], rcx, rdx
	.if rax <> NULL
		ret
	.endif
	
	cmp [_IsDll], TRUE			; A DLL fails quietly, like Windows does for a missing entry point
	je .Failed

	fastcall [_GetLastError]
	mov [dwLastError], eax

	mov rcx, [hModule]
	lea rdx, [szFileName]
	fastcall qword [_GetModuleFileNameA], rcx, rdx, 256

	; format message
	lea rcx, [szBuffer]
	mov rax, [lpApiName]
	test eax, 0xFFFF0000
	jnz .ByName
	
	lea rdx, [szGetProcAddressErrorO] ; Ordinal
	jmp @f
	
	.ByName:
	lea rdx, [szGetProcAddressError]  ; Name
	@@:
	
	mov r8, [lpApiName]
	lea r9, [szFileName]
	fastcall [_sprintf], rcx, rdx, r8, r9, [dwLastError]

	lea rdx, [szBuffer]
	lea r8, [szStosanPack]
	fastcall [_MessageBoxA], NULL, rdx, r8, 0x00000010

	.Failed:
	mov ecx, STATUS_ENTRYPOINT_NOT_FOUND
	jmp ImportFailed
endp


; An import could not be resolved (ecx = NTSTATUS, the code Windows itself uses for this).
; Reached by a jmp from inside nested procs, so the stack is unwound by hand.
ImportFailed:
	cmp [_IsDll], TRUE
	je @f
		; An exe cannot run without its imports: stop, with the exit code Windows would give
		and rsp, -16				; aligned stack for the call, whatever proc we came from
		sub rsp, 20h
		call qword [_ExitProcess]
	@@:
	; A DLL returns FALSE from its entry point: Windows unloads it and LoadLibrary fails, instead of the
	; whole host process being stopped. Back to the stack and frame of the entry, then the normal epilogue.
	mov [_StubFailed], TRUE
	mov rsp, [_EntryStack]
	mov rbp, [_EntryFrame]
	ADD RSP, 28h
	POP R15
	POP R14
	POP R13
	POP R12
	POP RDI
	POP RSI
	pop r9
	pop r8
	pop rdx
	pop rcx
	xor eax, eax				; FALSE
	ret


proc RebuildImportEntries uses rsi rdi r12, lpDllName, origFirstThunk, firstThunk
	; Save regs to memory. Fasm does not do this for us :( 
	mov [lpDllName], rcx
	mov [origFirstThunk], rdx
	mov [firstThunk], r8
	
	fastcall SafeLoadLibraryA, [lpDllName]
	
	mov rdi, rax
	
	; IAT Pointer
	mov r12, [firstThunk]
	add r12, [_ImageBase]
	
	mov rsi, [origFirstThunk]
	.if rsi = 0
		mov rsi, [firstThunk]
	.endif
	
	add rsi, [_ImageBase]
	IDDLoop:
	cmp qword[rsi], 0
	je Endloop
		mov rax, qword[rsi]
		mov rcx, 8000000000000000h ; By Ordinal ?
 		test rax, rcx
		
		jnz ByOrdinal
			add rax, [_ImageBase]
			add rax, 2 ; Skip Hint
			
			mov rcx, rax
			call CryptString
			
			;fastcall qword[_GetProcAddress], rdi, rax
			fastcall SafeGetProcAddress, rdi, rax
			
			mov [r12], rax	; Save IAT
			add rsi, 8
			add r12, 8
			jmp IDDLoop	
		
		ByOrdinal:
		not rcx
		AND rax, rcx
		
		fastcall qword[_GetProcAddress], rdi, rax
					
		mov [r12], rax
		add rsi, 8
		add r12, 8
		jmp IDDLoop

	
	Endloop:
	ret 
endp


CryptString:
	push rsi
	mov rsi, rcx
	L0:
	cmp byte[rsi], 0
	je @f
		mov al, [rsi]
		rol al, 4
		mov [rsi], al
		inc rsi
		jmp L0
	@@:
	mov rax, rcx
	pop rsi
	ret 


proc UncompressSection uses RSI r12 RDI, lpSection, RawSize, VirtualSize

	mov [lpSection], rcx
	mov [RawSize], rdx
	mov [VirtualSize], r8

 	fastcall qword [_VirtualAlloc], NULL, [VirtualSize], MEM_COMMIT, PAGE_READWRITE
 	;int3
 	.if rax <> NULL
 		mov r12, rax
		
		; The section starts with a PACK_HEADER, followed by the LZMA stream. Decompress into the
		; temporary buffer: the output would overwrite the input if we decoded in place.
		mov rsi, [lpSection]
		mov edx, [rsi+PACK_HEADER.UnpackedSize]
		lea r8, [rsi+sizeof.PACK_HEADER]
		movzx r9d, byte [rsi+PACK_HEADER.Props]
		fastcall LzmaDecode, r12, rdx, r8, r9

		; Code sections went through the call/jmp filter: undo it
		mov rsi, [lpSection]
		test byte [rsi+PACK_HEADER.Flags], PACK_FLAG_BCJ
		jz @f
			mov rcx, r12
			mov edx, [rsi+PACK_HEADER.UnpackedSize]
			mov r8, rsi
			sub r8, [_ImageBase]		; RVA of the section
			call BcjDecode
		@@:
	
		; Copy to section (the tail of the temporary buffer is zero, so is the rest of the section)
		mov rcx, [VirtualSize]
		mov RSI, r12
		mov RDI, [lpSection]
		rep movsb
		
		fastcall qword [_VirtualFree], r12, NULL, MEM_RELEASE
	.endif
	ret
endp



;--------------------------------------------------------------------------------------------------------------
;											LZMA decoder
;--------------------------------------------------------------------------------------------------------------
; Decodes a raw LZMA stream (no end marker) of known unpacked size, straight into a flat output buffer: the
; output itself serves as the dictionary. Follows the reference decoder of the LZMA specification
; (DOC/lzma-specification.txt in the LZMA SDK), written for clarity rather than speed.
;
;	lpDest		output buffer, dwDestSize bytes are written
;	dwDestSize	number of bytes to produce
;	lpSrc		LZMA stream (range coder data)
;	dwProps		properties byte: (pb * 5 + lp) * 9 + lc
;	returns		eax = 0 on success, 1 on corrupt data or out of memory
;
; Registers while decoding:
;	rbx  = probabilities		rsi  = input pointer		rdi  = output buffer
;	r12d = range				r13d = code					r14d = output position		r15d = output size
;--------------------------------------------------------------------------------------------------------------
proc LzmaDecode uses rbx rsi rdi r12 r13 r14 r15, lpDest, dwDestSize, lpSrc, dwProps
	mov rdi, rcx
	mov r15d, edx
	mov rsi, r8
	xor ebx, ebx

	; Split the properties byte: lc = props % 9, lp = (props / 9) % 5, pb = props / 45
	mov eax, r9d
	and eax, 0FFh
	xor edx, edx
	mov ecx, 9
	div ecx							; eax = props / 9, edx = lc
	mov [lzLc], edx
	xor edx, edx
	mov ecx, 5
	div ecx							; eax = pb, edx = lp
	mov ecx, eax
	mov eax, 1
	shl eax, cl
	dec eax
	mov [lzPbMask], eax				; (1 << pb) - 1
	mov ecx, edx
	mov eax, 1
	shl eax, cl
	dec eax
	mov [lzLpMask], eax				; (1 << lp) - 1

	; Number of probabilities: the fixed part plus 0x300 for each literal context (1 << (lc + lp) contexts)
	add ecx, [lzLc]
	mov eax, 300h
	shl eax, cl
	add eax, LZ_LITERAL
	mov [lzNumProbs], eax

	lea edx, [rax*2]
	fastcall qword [_VirtualAlloc], NULL, rdx, MEM_COMMIT, PAGE_READWRITE
	test rax, rax
	jz .Fail
	mov rbx, rax

	; Every probability starts at 0.5 (1024 out of 2048)
	xor eax, eax
	.InitProbs:
		mov word [rbx+rax*2], 1024
		inc eax
		cmp eax, [lzNumProbs]
		jb .InitProbs

	; Range decoder: the first byte is always 0, the next four are the initial code (big endian)
	mov r12d, 0FFFFFFFFh
	mov r13d, [rsi+1]
	bswap r13d
	add rsi, 5

	xor r14d, r14d
	mov [lzState], 0
	mov [lzRep0], 0
	mov [lzRep1], 0
	mov [lzRep2], 0
	mov [lzRep3], 0

	;
	; Main loop: one packet per iteration (a literal byte, a match or a rep match)
	;
	.Loop:
		cmp r14d, r15d
		jae .Done

		mov eax, r14d
		and eax, [lzPbMask]
		mov [lzPosState], eax

		; IsMatch[state][posState]: 0 = literal, 1 = some kind of match
		mov ecx, [lzState]
		shl ecx, 4
		add ecx, eax
		lea rdx, [rbx+LZ_ISMATCH*2+rcx*2]
		call RcBit
		test eax, eax
		jnz .Match

		;
		; Literal. Its probabilities depend on the previous byte (lc high bits) and the position (lp low bits).
		;
		xor eax, eax
		test r14d, r14d
		jz @f
			movzx eax, byte [rdi+r14-1]	; previous byte
		@@:
		mov ecx, 8
		sub ecx, [lzLc]
		shr eax, cl					; prevByte >> (8 - lc)
		mov edx, r14d
		and edx, [lzLpMask]
		mov ecx, [lzLc]
		shl edx, cl
		add eax, edx				; literal context
		imul eax, 300h
		lea r8, [rbx+LZ_LITERAL*2+rax*2]
		mov r9d, 1					; symbol, the leading 1 marks how many bits are decoded

		cmp [lzState], 7
		jb .LitPlain
		; After a match the byte at distance rep0 is a good predictor: decode bit by bit against it,
		; until the first bit that differs.
		mov eax, r14d
		sub eax, [lzRep0]
		dec eax
		movzx r10d, byte [rdi+rax]	; match byte
		.LitMatched:
			mov r11d, r10d
			shr r11d, 7
			and r11d, 1				; next bit of the match byte
			shl r10d, 1
			mov eax, r11d
			inc eax
			shl eax, 8				; probabilities 0x100 (match bit 0) or 0x200 (match bit 1)
			add eax, r9d
			lea rdx, [r8+rax*2]
			call RcBit
			lea r9d, [rax+r9*2]		; symbol = symbol * 2 + bit
			cmp eax, r11d
			jne .LitPlain
			cmp r9d, 100h
			jb .LitMatched
		.LitPlain:
			cmp r9d, 100h
			jae .LitDone
			lea rdx, [r8+r9*2]
			call RcBit
			lea r9d, [rax+r9*2]
			jmp .LitPlain
		.LitDone:
		mov [rdi+r14], r9b
		inc r14d

		; State after a literal: 0-3 -> 0, 4-9 -> state - 3, 10-11 -> state - 6
		mov eax, [lzState]
		cmp eax, 4
		jae @f
			xor eax, eax
			jmp .LitState
		@@:
		cmp eax, 10
		jae @f
			sub eax, 3
			jmp .LitState
		@@:
		sub eax, 6
		.LitState:
		mov [lzState], eax
		jmp .Loop

	;
	; Match: IsRep[state] tells a new distance (0) from a reuse of one of the last four distances (1)
	;
	.Match:
		mov ecx, [lzState]
		lea rdx, [rbx+LZ_ISREP*2+rcx*2]
		call RcBit
		test eax, eax
		jnz .Rep

		; New distance: shift the distance history
		mov eax, [lzRep2]
		mov [lzRep3], eax
		mov eax, [lzRep1]
		mov [lzRep2], eax
		mov eax, [lzRep0]
		mov [lzRep1], eax

		lea r8, [rbx+LZ_LENCODER*2]
		call LzLenDecode
		mov [lzLen], eax

		mov ecx, 7					; state: < 7 -> 7, else 10
		cmp [lzState], 7
		jb @f
			mov ecx, 10
		@@:
		mov [lzState], ecx

		mov eax, [lzLen]
		call LzDistance
		mov [lzRep0], eax
		cmp eax, r14d				; must point into what was already produced
		jae .Fail					; (also catches the end marker 0xFFFFFFFF, which we never write)
		jmp .CopyMatch

	.Rep:
		test r14d, r14d
		jz .Fail
		mov ecx, [lzState]
		lea rdx, [rbx+LZ_ISREPG0*2+rcx*2]
		call RcBit
		test eax, eax
		jnz .RepG1

		; Distance rep0. IsRep0Long = 0: a "short rep", just one byte
		mov ecx, [lzState]
		shl ecx, 4
		add ecx, [lzPosState]
		lea rdx, [rbx+LZ_ISREP0LONG*2+rcx*2]
		call RcBit
		test eax, eax
		jnz .RepLen

		mov ecx, 9					; state: < 7 -> 9, else 11
		cmp [lzState], 7
		jb @f
			mov ecx, 11
		@@:
		mov [lzState], ecx
		mov eax, r14d
		sub eax, [lzRep0]
		dec eax
		mov cl, [rdi+rax]
		mov [rdi+r14], cl
		inc r14d
		jmp .Loop

	.RepG1:
		; Distance rep1, rep2 or rep3: move it to the front of the history
		mov ecx, [lzState]
		lea rdx, [rbx+LZ_ISREPG1*2+rcx*2]
		call RcBit
		mov r10d, [lzRep1]
		test eax, eax
		jz .RepFront1
		mov ecx, [lzState]
		lea rdx, [rbx+LZ_ISREPG2*2+rcx*2]
		call RcBit
		mov r10d, [lzRep2]
		test eax, eax
		jz .RepFront2
		mov r10d, [lzRep3]
		mov eax, [lzRep2]
		mov [lzRep3], eax
	.RepFront2:
		mov eax, [lzRep1]
		mov [lzRep2], eax
	.RepFront1:
		mov eax, [lzRep0]
		mov [lzRep1], eax
		mov [lzRep0], r10d

	.RepLen:
		lea r8, [rbx+LZ_REPLENCODER*2]
		call LzLenDecode
		mov [lzLen], eax
		mov ecx, 8					; state: < 7 -> 8, else 11
		cmp [lzState], 7
		jb @f
			mov ecx, 11
		@@:
		mov [lzState], ecx

	.CopyMatch:
		; Copy len + 2 bytes from distance rep0 + 1. Byte by byte: source and destination may overlap.
		mov ecx, [lzLen]
		add ecx, 2
		mov eax, r15d
		sub eax, r14d
		cmp ecx, eax
		jbe @f
			mov ecx, eax			; never write past the end of the output
		@@:
		mov eax, r14d
		sub eax, [lzRep0]
		dec eax
		.CopyByte:
			mov dl, [rdi+rax]
			mov [rdi+r14], dl
			inc eax
			inc r14d
			dec ecx
			jnz .CopyByte
		jmp .Loop

	.Done:
	fastcall qword [_VirtualFree], rbx, 0, MEM_RELEASE
	xor eax, eax
	ret

	.Fail:
	test rbx, rbx
	jz @f
		fastcall qword [_VirtualFree], rbx, 0, MEM_RELEASE
	@@:
	mov eax, 1
	ret
endp

;
; Range decoder helpers. They share the decoder registers: r12d = range, r13d = code, rsi = input.
;

; RcBit: decodes one bit with an adaptive probability.
;	in:  rdx -> probability (16-bit, 0..2048 = chance that the bit is 0)
;	out: eax = bit. Clobbers ecx.
RcBit:
	movzx ecx, word [rdx]
	mov eax, r12d
	shr eax, 11
	imul eax, ecx					; bound = (range >> 11) * probability
	cmp r13d, eax
	jae .One
		mov r12d, eax				; bit 0: range = bound, probability goes up
		mov eax, 2048
		sub eax, ecx
		shr eax, 5
		add [rdx], ax
		xor eax, eax
		jmp .Normalize
	.One:
		sub r12d, eax				; bit 1: skip the bound, probability goes down
		sub r13d, eax
		mov eax, ecx
		shr eax, 5
		sub [rdx], ax
		mov eax, 1
	.Normalize:
	cmp r12d, 1 shl 24				; keep range above 2^24: shift in the next input byte
	jae .Done
		shl r12d, 8
		shl r13d, 8
		movzx ecx, byte [rsi]
		or r13d, ecx
		inc rsi
	.Done:
	ret

; RcTree: decodes a number of bits, most significant first, with a tree of probabilities.
;	in:  r8 -> tree (entry 1 is the root), r9d = number of bits
;	out: eax = value. Clobbers ecx, edx, r9, r10, r11.
RcTree:
	mov r11d, r9d
	mov r10d, 1
	.Bit:
		lea rdx, [r8+r10*2]
		call RcBit
		lea r10d, [rax+r10*2]		; m = m * 2 + bit
		dec r9d
		jnz .Bit
	mov ecx, r11d
	mov eax, 1
	shl eax, cl
	sub r10d, eax					; drop the leading 1
	mov eax, r10d
	ret

; RcTreeRev: like RcTree, but the bits come least significant first.
;	in:  r8 -> tree, r9d = number of bits
;	out: eax = value. Clobbers ecx, edx, r9, r10, r11.
RcTreeRev:
	push rbp
	mov r10d, 1						; position in the tree
	xor r11d, r11d					; value
	xor ebp, ebp					; bit number
	.Bit:
		lea rdx, [r8+r10*2]
		call RcBit
		lea r10d, [rax+r10*2]
		mov ecx, ebp
		shl eax, cl
		or r11d, eax
		inc ebp
		dec r9d
		jnz .Bit
	mov eax, r11d
	pop rbp
	ret

; RcDirect: decodes bits with a fixed probability of 0.5 (no model), most significant first.
;	in:  r9d = number of bits
;	out: eax = value. Clobbers ecx, r9, r10.
RcDirect:
	xor r10d, r10d
	.Bit:
		shr r12d, 1
		sub r13d, r12d
		mov eax, r13d
		sar eax, 31					; -1 if code went below zero (bit 0), else 0 (bit 1)
		mov ecx, r12d
		and ecx, eax
		add r13d, ecx				; bit 0: undo the subtraction
		lea r10d, [r10+r10+1]
		add r10d, eax				; value = value * 2 + bit
		cmp r12d, 1 shl 24
		jae @f
			shl r12d, 8
			shl r13d, 8
			movzx ecx, byte [rsi]
			or r13d, ecx
			inc rsi
		@@:
		dec r9d
		jnz .Bit
	mov eax, r10d
	ret

; LzLenDecode: decodes a match length.
;	in:  r8 -> length coder, [lzPosState]
;	out: eax = length - 2 (0..271)
LzLenDecode:
	mov rdx, r8						; Choice: 0 = length 0-7
	call RcBit
	test eax, eax
	jnz .NotLow
		mov eax, [lzPosState]
		shl eax, 3
		lea r8, [r8+LZ_LEN_LOW*2+rax*2]
		mov r9d, 3
		jmp RcTree
	.NotLow:
	lea rdx, [r8+LZ_LEN_CHOICE2*2]	; Choice2: 0 = length 8-15, 1 = length 16-271
	call RcBit
	test eax, eax
	jnz .High
		mov eax, [lzPosState]
		shl eax, 3
		lea r8, [r8+LZ_LEN_MID*2+rax*2]
		mov r9d, 3
		call RcTree
		add eax, 8
		ret
	.High:
	lea r8, [r8+LZ_LEN_HIGH*2]
	mov r9d, 8
	call RcTree
	add eax, 16
	ret

; LzDistance: decodes a match distance.
;	in:  eax = length - 2 (selects one of 4 slot trees)
;	out: eax = distance - 1
LzDistance:
	cmp eax, 3
	jbe @f
		mov eax, 3
	@@:
	shl eax, 6
	lea r8, [rbx+LZ_POSSLOT*2+rax*2]
	mov r9d, 6
	call RcTree						; distance slot 0..63
	cmp eax, 4
	jb .Done						; slots 0-3 are the distance itself

	mov ecx, eax
	shr ecx, 1
	dec ecx							; number of bits below the top two
	mov edx, eax
	and edx, 1
	or edx, 2
	shl edx, cl						; top two bits: 1 and the low bit of the slot
	mov [lzDist], edx
	cmp eax, 14
	jae .Large

	; Slots 4-13: the remaining bits through a small reverse tree per slot
	sub edx, eax
	lea r8, [rbx+LZ_SPECPOS*2+rdx*2]
	mov r9d, ecx
	call RcTreeRev
	add eax, [lzDist]
	ret

	.Large:
	; Slots 14-63: middle bits without a model, the low 4 bits through the align tree
	lea r9d, [rcx-4]
	call RcDirect
	shl eax, 4
	add [lzDist], eax
	lea r8, [rbx+LZ_ALIGN*2]
	mov r9d, 4
	call RcTreeRev
	add eax, [lzDist]
	.Done:
	ret

;--------------------------------------------------------------------------------------------------------------
; BcjDecode: undoes the call/jmp filter of the builder (BcjEncode in PEImage.cpp). After every E8 (call) or
; E9 (jmp) byte, a target whose top byte is 00 or FF was turned from relative into an absolute RVA (with
; 25-bit wrap-around); turn it back. The next 4 bytes are skipped either way, exactly like the encoder.
;	in:  rcx -> data, edx = size, r8d = RVA of the data
;	Clobbers rax, rdx, r9, r10, r11.
;--------------------------------------------------------------------------------------------------------------
BcjDecode:
	cmp edx, 5
	jb .Done
	sub edx, 4						; an E8/E9 needs 4 more bytes behind it
	xor eax, eax
	.Next:
		cmp eax, edx
		jae .Done
		mov r9b, [rcx+rax]
		cmp r9b, 0E8h
		je .Branch
		cmp r9b, 0E9h
		je .Branch
		inc eax
		jmp .Next
	.Branch:
		mov r10d, [rcx+rax+1]
		mov r11d, r10d
		shr r11d, 24
		jz .Convert
		cmp r11d, 0FFh
		jne .Skip
	.Convert:
		lea r11d, [r8+rax+5]		; RVA of the next instruction
		sub r10d, r11d				; absolute -> relative
		and r10d, 01FFFFFFh
		test r10d, 01000000h
		jz @f
			or r10d, 0FF000000h		; sign-extend bit 24
		@@:
		mov [rcx+rax+1], r10d
	.Skip:
		add eax, 5
		jmp .Next
	.Done:
	ret

;--------------------------------------------------------------------------------------------------------------
;											DATA PART
;--------------------------------------------------------------------------------------------------------------



;align 8
	_OrgEntryPoint			DQ 0
	_KernelBase 			DQ 0
	_NtDllBase				DQ 0
	_ImageBase				DQ 0
	_FileImageBase			DQ 0	; Image base as specified in the PE header
	_EntryStack				DQ 0	; rsp after the entry's pushes (for ImportFailed)
	_EntryFrame				DQ 0	; rbp at entry: procs use it as frame pointer
	_IsDll					DQ 0	; Started through LoaderDLLStub (qwords keep the data after them aligned)
	_StubFailed				DQ 0	; A DLL could not be set up: its entry point returned FALSE
	_CompressedSections 	DQ 0

	_GetModuleHandle		DQ 0
	_VirtualProtect			DQ 0
	_VirtualAlloc			DQ 0
	_VirtualFree			DQ 0
	_GetModuleFileNameA		DQ 0
	_CreateFile				DQ 0
	_GlobalAlloc			DQ 0
	_GlobalFree		 		DQ 0
	_ReadFile				DQ 0
	_GetFileSize			DQ 0
	_CloseHandle			DQ 0
	_MessageBoxA			DQ 0
	_sprintf				DQ 0
	_GetLastError			DQ 0
	_ExitProcess			DQ 0
	_User32Base				DQ 0

ALIGN 4
	dwOldProtect					dd 0

	; LZMA decoder state (the stub is single-threaded while it decompresses)
	lzState							dd 0	; 0..11: kind of the last packets (literal, match, rep, short rep)
	lzRep0							dd 0	; last four match distances (minus one)
	lzRep1							dd 0
	lzRep2							dd 0
	lzRep3							dd 0
	lzLen							dd 0	; match length - 2
	lzPosState						dd 0	; output position & pbMask
	lzLc							dd 0	; literal context bits
	lzLpMask						dd 0	; (1 << lp) - 1
	lzPbMask						dd 0	; (1 << pb) - 1
	lzNumProbs						dd 0
	lzDist							dd 0	; distance being decoded
	
	; Relocations	
	RealRelocationRva				dd 0
	RealRelocationSize				dd 0
	
	; Resources
	ResourceRva						dd 0	; Rva from compressed Resource chunck
	ResourceSize					dd 0	; Size of original uncompressed resource chunck
	ResourceSizeCompressed			dd 0	; Compressed size
	

OrigImportTable:; IMPORT_RVA_INFO	0,0,0		
rept 100
 {
   local s
   s IMPORT_RVA_INFO 0,0,0
 }
     
     
ALIGN 1	
	szNTDLL				db "NTDLL.DLL",0
	szGetModuleHandle		db "GetModuleHandleA",0
	szVirtualProtect		db "VirtualProtect",0
	szVirtualAlloc			db "VirtualAlloc",0
	szVirtualFree			db "VirtualFree", 0
	szGetModuleFileNameA	db "GetModuleFileNameA",0
	szCreateFile			db "CreateFileA",0
	szGlobalAlloc			db "GlobalAlloc",0
	szGlobalFree			db "GlobalFree",0
	szReadFile				db "ReadFile",0
	szGetFileSize			db "GetFileSize",0
	szCloseHandle			db "CloseHandle",0

	szUSER32				db "USER32.DLL",0
	szBuffer				db 512 dup (0) 
	szStosanPack			db "StosanPack",0	; Title of the error message boxes
	szLoadLibraryError		db "Failure in loading DLL '%s'. File may be missing or corrupt.",13,10,"Errorcode %08X.",0
	szGetProcAddressError	db "Could not find entrypoint of api '%s' in module '%s'",13,10,"Errorcode %08X",0
	szGetProcAddressErrorO	db "Could not find entrypoint of api %04X in module '%s'",13,10,"Errorcode %08X",0
	szMessageBoxA			db "MessageBoxA",0
	szGetLastError			db "GetLastError",0
	szSprintf				db "sprintf",0
	szExitProcess			db "ExitProcess",0


;--------------------------------------------------------------------------------------------------------------
;											New TLS Directory
;--------------------------------------------------------------------------------------------------------------
safe_to_callback_tls	db 0
delayed_tls_callback	db 0

align 4
tls_original			IMAGE_TLS_DIRECTORY64 0,0,0,0,0,0

nop
nop
nop
nop
nop
nop
nop
nop

tls_proxy				IMAGE_TLS_DIRECTORY64 0, 0, tlsIndex, tlsCallbackArray, 0, 0	; 2 VA's ->RELOCATION ENTRY


tlsIndex				dq 0	; DWORD of QWORD?
tlsDllHandle			dq 0
tlsReason				dq 0
tlsReserved				dq 0


nop
nop
nop
nop
nop
nop
nop
nop
tlsCallbackArray:
dq	myTlsCallback		; Another VA	->RELOCATION ENTRY
dq	0



proc myTlsCallback uses RSI, DllHandle, Reason, Reserved
	;int3
	mov [DllHandle], rcx
	mov [Reason], rdx
	mov [Reserved], r8
	
	cmp [safe_to_callback_tls], TRUE
	jne RememberTls

	SUB RSP, 20h	; Only 20h, the PROC directive takes care of the stack alignment	
	lea rsi, [tls_original]
	mov rsi, [rsi+IMAGE_TLS_DIRECTORY64.AddressOfCallBacks]
	.if rsi <> NULL
		.while qword [rsi] <> NULL
			
			mov rcx, [DllHandle]
			mov rdx, [Reason]
			mov r8, [Reserved]
			fastcall qword [rsi], rcx, rdx, r8

			add rsi, 8
		.endw
	.endif
	add rsp, 20h
	ret
	
	RememberTls:
	cmp rdx, DLL_PROCESS_ATTACH		; Only the process attach is replayed later
	jne @f
		mov [delayed_tls_callback], TRUE
		mov [tlsDllHandle], rcx
		mov [tlsReason], rdx
		mov [tlsReserved], R8
	@@:
	ret
endp

;--------------------------------------------------------------------------------------------------------------
;											Imports for windows Loader 
;--------------------------------------------------------------------------------------------------------------
szKernel32: 		DB "kernel32.dll",0,0

szGetProcAddress:	DB 0,0,"GetProcAddress",0	; Hint plus function string
szLoadLibraryA:		DB 0,0,"LoadLibraryA",0		; Hint plus function string

;ALIGN 8
NEW_IAT:
_GetProcAddress:	DQ szGetProcAddress-LoaderStub		; Initialised with the offset in the stub (STUB_SET_FIXUP_RVA adds the RVA)
_LoadLibraryA:		DQ szLoadLibraryA-LoaderStub		; Initialised with the offset in the stub (STUB_SET_FIXUP_RVA adds the RVA)
					DQ 0								; End of IAT

ALIGN 4
ImportTable: 
DD	NEW_IAT-LoaderStub			; OriginalFirstThunk
DD 	0							; TimeDateStamp
DD	0 							; ForwarderChain
DD	szKernel32-LoaderStub		; Name
DD 	NEW_IAT-LoaderStub			; FirstThunk

DD 	0
DD	0
DD	0
DD	0
DD	0		; End of new ImportTable

nop
nop
nop
nop
nop
nop
nop
nop

; The packed image's own relocation blocks (for the VAs in tls_proxy and tlsCallbackArray) and a copy of the
; TLS template are not part of the stub: the builder appends them behind it in .ldata (see ProtectFile).

align 4	; Keeps StubStop DWORD aligned
dd 0
StubStop:		





;--------------------------------------------------------------------------------------------------------------
;			From here on the rest of the code is not part of the stub
;--------------------------------------------------------------------------------------------------------------
; Functions called from within C++ code to set some information.


; Definitions
STUB_SET_OEP					=	0
STUB_SET_FIXUP_RVA				= 	1
STUB_SET_FIXUP_VA				= 	2
STUB_SET_IMPORTS				= 	3
STUB_SET_COMPRESSED_SECTIONS	=	4
STUB_SET_RELOCATIONS			= 	5
STUB_SET_RESOURCES				= 	6
STUB_SET_TLS					= 	7
STUB_SET_IMAGEBASE				=	8
STUB_SET_TLS_TEMPLATE			=	9
 
goStubSet:  
 	push rsi
 	push rdi
	mov rax, rdx
	
	cmp rcx, STUB_SET_OEP			; Set _OrgEntryPoint
	jne @f 
		mov qword[_OrgEntryPoint], rax
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_SET_FIXUP_RVA		; RVA's corrections.
	jne @f
		lea rax, [ImportTable]
		mov rcx, rdx
		
		; First init again with default values
		mov dword[rax], NEW_IAT-LoaderStub				; OriginalFirstThunk
		add dword[rax], ecx
		
		mov dword[rax+0Ch], szKernel32-LoaderStub		; Name
		add dword[rax+0Ch], ecx
		
		mov dword[rax+10h], NEW_IAT-LoaderStub			; FirstThunk
		add dword[rax+10h], ecx
		
		lea rax, [_GetProcAddress]
		mov qword[rax], szGetProcAddress-LoaderStub		; Rva GetProcAddress
		add qword[rax], rcx		
		
		lea rax, [_LoadLibraryA]
		mov qword[rax], szLoadLibraryA-LoaderStub		; Rva LoadLibraryA
		add qword[_LoadLibraryA], rcx
		

		jmp .ExitStub
	@@:

	cmp rcx, STUB_SET_FIXUP_VA		; Delta corrections (VA's).
	jne @f
	
		mov rcx, rdx
		
		lea rax, [tls_proxy]
		mov [rax+IMAGE_TLS_DIRECTORY64.AddressOfIndex], tlsIndex-LoaderStub			; WARNING !! These are NOT RVA's -> WE NEED RELOCATION RECORDS 
		add [rax+IMAGE_TLS_DIRECTORY64.AddressOfIndex], rcx 
		mov [rax+IMAGE_TLS_DIRECTORY64.AddressOfCallBacks], tlsCallbackArray-LoaderStub
		add [rax+IMAGE_TLS_DIRECTORY64.AddressOfCallBacks], rcx 
		
		lea rax, [tlsCallbackArray]
		mov qword [rax], myTlsCallback-LoaderStub
		add [rax], rcx
				
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_SET_IMPORTS			; Fill up original Imports
	jne @f
		mov RCX, sizeof.IMPORT_RVA_INFO * IT_SIZE
		mov RSI, rdx
		lea RDI, [OrigImportTable]
		rep movsb
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_SET_COMPRESSED_SECTIONS			; Compressed sections
	jne @f
		mov qword[_CompressedSections], rdx
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_SET_RELOCATIONS
	jne @f
		mov dword[RealRelocationSize], edx
		shr rdx, 32
		mov dword[RealRelocationRva], edx
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_SET_IMAGEBASE			; Preferred image base from the PE header
	jne @f
		mov qword[_FileImageBase], rdx
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_SET_RESOURCES			; Resource uncompressesion info
	jne @f
		mov dword[ResourceRva], edx
		mov dword[ResourceSize], r8d
		mov dword[ResourceSizeCompressed], r9d
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_SET_TLS				; Tls stuff
	jne @f
		mov rcx, sizeof.IMAGE_TLS_DIRECTORY64
		lea rdi, [tls_original]
		mov rsi, rdx
		rep movsb
		
		push [tls_original.StartAddressOfRawData]
		pop [tls_proxy.StartAddressOfRawData]
		
		push [tls_original.EndAddressOfRawData]
		pop [tls_proxy.EndAddressOfRawData]

		mov eax, [tls_original.SizeOfZeroFill]			; Size of the zero-initialised tail of the TLS block
		mov [tls_proxy.SizeOfZeroFill], eax
		mov eax, [tls_original.Characteristics]			; Alignment flags
		mov [tls_proxy.Characteristics], eax

		jmp .ExitStub
	@@:

	cmp rcx, STUB_SET_TLS_TEMPLATE		; VA and size of the copy of the TLS template behind the stub
	jne @f
		mov [tls_proxy.StartAddressOfRawData], rdx
		add rdx, r8
		mov [tls_proxy.EndAddressOfRawData], rdx
		jmp .ExitStub
	@@:
	
	.ExitStub:
	pop rdi
	pop rsi
	ret 

; Definitions
STUB_GET_STUBSIZE				=	0
STUB_GET_STUBADDRESS			=	1
STUB_GET_IMPORTTABLE			=	2
STUB_GET_DLL_ENTRYPOINT			=	3
STUB_GET_TLS_DIRECTORY			= 	5
STUB_GET_TLS_CALLBACKS			=	6


; Functions called from within C++ code to give us some needed information.
goStubGet:
	mov rax, -1
	
	cmp rcx, STUB_GET_STUBSIZE ; Get Stub Size
	jne @f 
		mov rax, StubStop-LoaderStub
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_GET_STUBADDRESS ; Get Stub Address
	jne @f 
		lea rax, [LoaderStub]
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_GET_IMPORTTABLE ; Get Address Of Import Table
	jne @f 
		lea rax, [ImportTable]
		jmp .ExitStub
	@@:
	
	cmp rcx, STUB_GET_DLL_ENTRYPOINT ; Get Address Of Dll-EntryPoint
	jne @f 
		lea rax, [LoaderDLLStub]	
		jmp .ExitStub
	@@:

	
	cmp rcx, STUB_GET_TLS_DIRECTORY	; Get address of Tls-Proxy
	jne @f
		lea rax, [tls_proxy]
		jmp .ExitStub
	@@:

	cmp rcx, STUB_GET_TLS_CALLBACKS	; Get address of the proxy's callback array
	jne @f
		lea rax, [tlsCallbackArray]
		jmp .ExitStub
	@@:
	
	.ExitStub:
	ret 



