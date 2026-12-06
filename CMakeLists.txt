cmake_minimum_required(VERSION 3.25)
project(StosanPack LANGUAGES C CXX)

# The PackEngine is a native Windows x64 tool: it links a FASM-assembled
# loader stub (MS64 COFF) and uses the Win32 PE loader APIs.
if(NOT WIN32)
    message(FATAL_ERROR "PackEngine is Windows x64 only. Build on Windows with MSVC + FASM.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# --- FASM: assemble the loader stub into a COFF object, linked into the engine ---
set(FASM_EXE "D:/fasmw/FASM.EXE" CACHE FILEPATH "Path to the FASM command-line assembler")
set(FASM_INCLUDE "D:/fasmw/INCLUDE" CACHE PATH "FASM INCLUDE dir that holds win64a.inc")

set(STUB_DIR ${CMAKE_CURRENT_SOURCE_DIR}/engine/stub)
set(STUB_OBJ ${CMAKE_CURRENT_BINARY_DIR}/LoaderStub.obj)

add_custom_command(
    OUTPUT  ${STUB_OBJ}
    COMMAND ${CMAKE_COMMAND} -E env "INCLUDE=${FASM_INCLUDE}"
            "${FASM_EXE}" "${STUB_DIR}/LoaderStub.asm" "${STUB_OBJ}"
    DEPENDS ${STUB_DIR}/LoaderStub.asm
            ${STUB_DIR}/Struct64.inc
            ${STUB_DIR}/WinNT.inc
    COMMENT "Assembling loader stub with FASM"
    VERBATIM
)

add_executable(packengine
    engine/PackEngine.cpp
    engine/PEImage.cpp
    engine/stdafx.cpp
    # LZMA encoder (LZMA SDK, public domain). The decoder lives in the stub (FASM).
    engine/lzma/LzmaEnc.c
    engine/lzma/LzFind.c
    engine/lzma/LzFindOpt.c
    engine/lzma/CpuArch.c
    ${STUB_OBJ}
)

target_include_directories(packengine PRIVATE
    engine
    engine/stub
    engine/lzma
)

# Z7_ST: single-threaded LZMA encoder (no multithreaded match finder).
target_compile_definitions(packengine PRIVATE _UNICODE UNICODE Z7_ST)

# MapFileAndCheckSum (PEImage::SaveFile) lives in imagehlp.
target_link_libraries(packengine PRIVATE imagehlp)

# The loader stub lives in its own section named 'code'. The builder patches
# OEP / imports / relocations into the embedded stub before copying it into the
# target, so that section must stay writable at runtime.
if(MSVC)
    target_link_options(packengine PRIVATE "/SECTION:code,ERW")
endif()

set_target_properties(packengine PROPERTIES OUTPUT_NAME "packengine")

# --- lzmatest: round-trips real data through the stub's FASM LZMA decoder (see tests/lzmatest.cpp) ---
add_executable(lzmatest
    tests/lzmatest.cpp
    engine/lzma/LzmaEnc.c
    engine/lzma/LzFind.c
    engine/lzma/LzFindOpt.c
    engine/lzma/CpuArch.c
    ${STUB_OBJ}
)
target_include_directories(lzmatest PRIVATE engine/lzma)
target_compile_definitions(lzmatest PRIVATE Z7_ST)
if(MSVC)
    target_link_options(lzmatest PRIVATE "/SECTION:code,ERW")	# the decoder keeps its state in the stub section
endif()
