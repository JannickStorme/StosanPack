cmake_minimum_required(VERSION 3.25)
project(StosanPack LANGUAGES C CXX)

# The PackEngine is a native Windows x64 tool: it links a FASM-assembled
# loader stub (MS64 COFF) and uses the Win32 PE loader APIs.
if(NOT WIN32)
    message(FATAL_ERROR "PackEngine is Windows x64 only. Build on Windows with MSVC + FASM.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Our own C++ code builds warning-free at /W4. The LZMA SDK (C) keeps the default level.
if(MSVC)
    add_compile_options($<$<COMPILE_LANGUAGE:CXX>:/W4>)
endif()

# --- FASM: assemble the loader stub into a COFF object, linked into the engine ---
# FASM is looked up on PATH; its INCLUDE dir is taken from next to FASM.EXE.
# Override either with -DFASM_EXE=... / -DFASM_INCLUDE=...
find_program(FASM_EXE NAMES fasm DOC "Path to the FASM command-line assembler")
if(NOT FASM_EXE)
    message(FATAL_ERROR "FASM not found. Put the FASM folder on PATH or pass -DFASM_EXE=<path to FASM.EXE>.")
endif()
cmake_path(GET FASM_EXE PARENT_PATH FASM_DIR)
set(FASM_INCLUDE "${FASM_DIR}/INCLUDE" CACHE PATH "FASM INCLUDE dir that holds win64a.inc")
if(NOT EXISTS "${FASM_INCLUDE}/win64a.inc")
    message(FATAL_ERROR "win64a.inc not found in ${FASM_INCLUDE}. Pass -DFASM_INCLUDE=<FASM INCLUDE dir>.")
endif()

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

# UNICODE: wide-character Win32 APIs. _WIN32_WINNT 0x0A00: needs Windows 10 or later to run the packer itself
# (packed programs do not depend on it). Z7_ST: single-threaded LZMA encoder (no multithreaded match finder).
target_compile_definitions(packengine PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 Z7_ST)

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
