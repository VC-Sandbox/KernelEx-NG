#!/bin/bash
# build-makensis251.sh SRC_TAR BIN_ZIP OUTDIR: makensis 2.51 for the build machine (Linux, 64-bit), for
# "make -f Makefile.clang installer MAKENSIS=OUTDIR/nsis-2.51/makensis".
#
#   SRC_TAR  nsis-2.51-src.tar.bz2  (NSIS project, sourceforge.net/projects/nsis, "NSIS 2/2.51")
#            sha256 43d4c9209847e35eb6e2c7cd5a7586e1445374c056c2c7899e40a080e17a1be7
#   BIN_ZIP  nsis-2.51.zip          (same place: the official Windows stubs, plug-ins and include files)
#            sha256 43065a52a586166174c87294ae322baef898af8b782019e8a7ffd625f64f8e35
#
# KernelEx 4.5.2's setup was made with NSIS 2.44; NSIS 2 stubs are the ones that run on Windows 95/98. The
# official zip has no Linux makensis, so it is compiled here from the source (no scons needed) and put next to the
# zip's Stubs/Plugins/Include (makensis finds them through NSISDIR). NSIS 2.51's POSIX makensis is not 64-bit
# clean; three fixes, on the build machine only (nothing in the setup changes):
#   - Platform.h: LONG/ULONG are 32-bit (PE structure layouts), ULONG_PTR is pointer-sized, IMAGE_FIRST_SECTION
#     does not cut the header pointer to 32 bits; COLORREF/HBRUSH are 32-bit, because script.cpp uses
#     sizeof(ctlcolors) for the record offsets of SetCtlColors (with 8-byte ones a setup with two or more colour
#     records read past its header and could fail with "Error decompressing data" on Windows 95);
#   - Plugins.cpp: the export name table is read as 32-bit RVAs;
#   - ResourceEditor: positions written into the resource section are kept as pointers, not DWORDs.
# The default build options of NSIS's SCons/config.py are used, so makensis matches the official stubs.
# Checked: KernelEx.nsi built with this makensis is byte-identical to the official makensis.exe 2.51 (under wine).
set -e
SRC_TAR=$1; BIN_ZIP=$2; OUT=$3
[ -f "$SRC_TAR" ] && [ -f "$BIN_ZIP" ] && [ -n "$OUT" ] || { sed -n 2,9p "$0"; exit 1; }
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
rm -rf "$OUT/src" "$OUT/obj" "$OUT/cfg" "$OUT/nsis-2.51"
mkdir -p "$OUT/src" "$OUT/obj" "$OUT/cfg"
tar -xjf "$SRC_TAR" -C "$OUT/src"
(cd "$OUT" && unzip -q "$BIN_ZIP")
S="$OUT/src/nsis-2.51-src/Source"

python3 - "$S" <<'EOF'
import sys
d = sys.argv[1]
def patch(name, pairs):
    p = d + '/' + name
    s = open(p).read()
    for a, b in pairs:
        if a not in s:
            sys.exit('build-makensis251: %s: not found: %r' % (name, a[:60]))
        s = s.replace(a, b)
    open(p, 'w').write(s)
patch('Platform.h', [
    ("typedef long LONG;\ntypedef unsigned long ULONG;",
     "typedef int LONG;              /* 64-bit build host: 32-bit like Win32 */\ntypedef unsigned int ULONG;"),
    ("#ifndef ULONG_PTR\n#  define ULONG_PTR DWORD",
     "#ifndef ULONG_PTR\ntypedef unsigned long nsis_host_ulong_ptr;   /* 64-bit build host: pointer-sized */\n"
     "#  define ULONG_PTR nsis_host_ulong_ptr"),
    ("#    define IMAGE_FIRST_SECTION(h) ( PIMAGE_SECTION_HEADER( (DWORD) h + \\",
     "#    define IMAGE_FIRST_SECTION(h) ( PIMAGE_SECTION_HEADER( (ULONG_PTR) h + \\"),
    ("typedef unsigned long COLORREF;\ntypedef unsigned long HBRUSH;",
     "typedef unsigned int COLORREF;  /* 64-bit build host: 32-bit like Win32 (ctlcolors layout) */\n"
     "typedef unsigned int HBRUSH;"),
])
patch('Plugins.cpp', [
    ("unsigned long *names = (unsigned long*)((unsigned long) exports + (char *) na - ExportDirVA);",
     "DWORD *names = (DWORD*)((char*) exports + na - ExportDirVA); /* 64-bit host: 4-byte RVAs */"),
])
patch('ResourceEditor.h', [
    ("void SetOffsets(CResourceDirectory* resDir, DWORD newResDirAt);",
     "void SetOffsets(CResourceDirectory* resDir, ULONG_PTR newResDirAt);"),
] + [("DWORD m_dwWrittenAt;", "ULONG_PTR m_dwWrittenAt; /* 64-bit build host: a pointer */")])
patch('ResourceEditor.cpp', [
    ("#ifndef _WIN32\nstatic inline ULONG ConvertEndianness(ULONG u) {\n  return FIX_ENDIAN_INT32(u);\n}\n#endif\n",
     "/* (ULONG is DWORD on the 64-bit build host) */\n"),
    ("m_dwWrittenAt = DWORD(seeker);", "m_dwWrittenAt = ULONG_PTR(seeker);"),
    ("SetOffsets(m_cResDir, DWORD(pbRsrcSec));", "SetOffsets(m_cResDir, ULONG_PTR(pbRsrcSec));"),
    ("void CResourceEditor::SetOffsets(CResourceDirectory* resDir, DWORD newResDirAt) {",
     "void CResourceEditor::SetOffsets(CResourceDirectory* resDir, ULONG_PTR newResDirAt) {"),
    ("OffsetToDirectory = resDir->GetEntry(i)->GetSubDirectory()->m_dwWrittenAt - newResDirAt;",
     "OffsetToDirectory = (DWORD)(resDir->GetEntry(i)->GetSubDirectory()->m_dwWrittenAt - newResDirAt);"),
    ("ConvertEndianness(resDir->GetEntry(i)->GetDataEntry()->m_dwWrittenAt - newResDirAt)",
     "ConvertEndianness((DWORD)(resDir->GetEntry(i)->GetDataEntry()->m_dwWrittenAt - newResDirAt))"),
    ("ConvertEndianness(DWORD(seeker) - DWORD(pbRsrcSec))", "ConvertEndianness((DWORD)(seeker - pbRsrcSec))"),
    ("= ConvertEndianness(seeker - pbRsrcSec + m_dwResourceSectionVA);",
     "= ConvertEndianness((DWORD)(seeker - pbRsrcSec + m_dwResourceSectionVA));"),
])
EOF
# the headers NSIS's SConstruct writes, with SCons/config.py's defaults
H="$OUT/cfg"; ON="NSIS_CONFIG_UNINSTALL_SUPPORT NSIS_CONFIG_LICENSEPAGE NSIS_CONFIG_COMPONENTPAGE NSIS_CONFIG_SILENT_SUPPORT
  NSIS_CONFIG_VISIBLE_SUPPORT NSIS_CONFIG_ENHANCEDUI_SUPPORT NSIS_CONFIG_COMPRESSION_SUPPORT"
ON2="NSIS_CONFIG_CRC_SUPPORT NSIS_SUPPORT_BGBG NSIS_SUPPORT_CODECALLBACKS NSIS_SUPPORT_MOVEONREBOOT NSIS_SUPPORT_ACTIVEXREG
  NSIS_SUPPORT_INTOPTS NSIS_SUPPORT_STROPTS NSIS_SUPPORT_STACK NSIS_SUPPORT_FILEFUNCTIONS NSIS_SUPPORT_FINDFIRST
  NSIS_SUPPORT_CREATESHORTCUT NSIS_SUPPORT_INIFILES NSIS_SUPPORT_REGISTRYFUNCTIONS NSIS_SUPPORT_COPYFILES NSIS_SUPPORT_REBOOT
  NSIS_SUPPORT_FNUTIL NSIS_SUPPORT_EXECUTE NSIS_SUPPORT_SHELLEXECUTE NSIS_SUPPORT_GETDLLVERSION NSIS_SUPPORT_GETFILETIME
  NSIS_SUPPORT_HWNDS NSIS_SUPPORT_ENVIRONMENT NSIS_SUPPORT_RMDIR NSIS_SUPPORT_FILE NSIS_SUPPORT_DELETE NSIS_SUPPORT_RENAME
  NSIS_SUPPORT_MESSAGEBOX NSIS_SUPPORT_VERSION_INFO NSIS_SUPPORT_STANDARD_PREDEFINES NSIS_LOCKWINDOW_SUPPORT
  NSIS_CONFIG_PLUGIN_SUPPORT NSIS_FIX_COMMENT_HANDLING"
{ echo '#define NSIS_MAX_STRLEN 1024'; echo '#define NSIS_MAX_INST_TYPES 32'; echo '#define NSIS_DEFAULT_LANG 1033'
  for d in $ON; do echo "#define $d"; done; echo '#define NSIS_COMPRESS_BZIP2_LEVEL 9'
  for d in $ON2; do echo "#define $d"; done; echo '#define NSIS_VARS_SECTION ".ndata"'; } > "$H/nsis-sconf.h"
{ echo 'definedlist.add("NSIS_MAX_STRLEN", "1024");'; echo 'definedlist.add("NSIS_MAX_INST_TYPES", "32");'
  echo 'definedlist.add("NSIS_DEFAULT_LANG", "1033");'; for d in $ON; do echo "definedlist.add(\"$d\");"; done
  echo 'definedlist.add("NSIS_COMPRESS_BZIP2_LEVEL", "9");'; for d in $ON2; do echo "definedlist.add(\"$d\");"; done
  echo 'definedlist.add("NSIS_VARS_SECTION", ".ndata");'; } > "$H/nsis-defines.h"
echo '#define NSIS_VERSION "v2.51"' > "$H/nsis-version.h"

# Source/SConscript's file list; -O0: the old code is not written for today's optimizers
FILES="build.cpp clzma.cpp crc32.c DialogTemplate.cpp dirreader.cpp fileform.cpp growbuf.cpp icon.cpp lang.cpp
  lineparse.cpp makenssi.cpp manifest.cpp mmap.cpp Plugins.cpp ResourceEditor.cpp ResourceVersionInfo.cpp script.cpp
  ShConstants.cpp strlist.cpp tokens.cpp util.cpp winchar.cpp writer.cpp bzip2/blocksort.c bzip2/bzlib.c
  bzip2/compress.c bzip2/huffman.c 7zip/7zGuids.cpp 7zip/7zip/Common/OutBuffer.cpp 7zip/7zip/Common/StreamUtils.cpp
  7zip/7zip/Compress/LZ/LZInWindow.cpp 7zip/7zip/Compress/LZMA/LZMAEncoder.cpp
  7zip/7zip/Compress/RangeCoder/RangeCoderBit.cpp 7zip/Common/Alloc.cpp 7zip/Common/CRC.cpp zlib/deflate.c zlib/trees.c"
cd "$S"
for f in $FILES; do
  o="$OUT/obj/$(echo $f | tr / _).o"
  case $f in *.c) cc=gcc; std= ;; *) cc=g++; std="-std=gnu++98 -fpermissive" ;; esac
  $cc -O0 -fno-strict-aliasing -fwrapv -w $std -I"$H" -I. -D_WIN32_IE=0x0500 -DNSISCALL= -DCOMPRESS_MF_BT -c $f -o "$o"
done
g++ -o "$OUT/nsis-2.51/makensis" "$OUT"/obj/*.o -lpthread
echo "built $OUT/nsis-2.51/makensis ($("$OUT/nsis-2.51/makensis" -VERSION))"
