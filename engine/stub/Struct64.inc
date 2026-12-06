; --------------------------------------------------------------------------------
;									STRUCTURE DEFENITIONS
; --------------------------------------------------------------------------------

struct  BASE_RELOCATION_BLOCK
	PageRva		dd	?
	BlockSize	dd	?
ends

struct IMAGE_TLS_DIRECTORY64
    StartAddressOfRawData		dq 0
    EndAddressOfRawData			dq 0
    AddressOfIndex				dq 0
    AddressOfCallBacks			dq 0
    SizeOfZeroFill				dd 0
    Characteristics				dd 0
ends