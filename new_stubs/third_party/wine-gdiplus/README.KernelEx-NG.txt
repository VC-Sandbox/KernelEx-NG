Wine's GDI+ for KernelEx-NG's gdiplus.dll
=========================================

What this is
  Wine's implementation of the GDI+ flat API (dlls/gdiplus), built for Windows 98 as KernelEx-NG's gdiplus.dll in place
  of the build 125 stub that had 13 functions (PNG/BMP bitmaps only). 616 functions; drawing goes through GDI32.
  Wine's GDI+ is an independent implementation written from the public documentation; it contains no Microsoft code.

Microsoft's GDI+ is better where it is available
  Microsoft's own GDI+ is the reference implementation. Users can install it themselves (the "GDI+ redistributable"
  download Microsoft published for Windows 98/ME/NT 4.0/2000, or gdiplus.dll from Windows XP copied to
  C:\WINDOWS\SYSTEM). KEXSETUP never replaces a Microsoft gdiplus.dll it finds there, and /u never deletes one.
  KernelEx-NG does not ship Microsoft's DLL.

Origin
  Wine 9.0 (https://dl.winehq.org/wine/source/9.0/wine-9.0.tar.xz).
  src/         dlls/gdiplus/*.c, gdiplus_private.h, gdiplus.spec - unchanged except the files named below
  include/     include/gdiplus*.h, include/wine/list.h, include/wine/heap.h - unchanged
  COPYING.LIB, AUTHORS from the same tree.

License
  GNU Lesser General Public License 2.1 or later (COPYING.LIB), like all of Wine. KernelEx-NG as a whole is GPL 2.0;
  LGPL 2.1 code may be used in it (LGPL 2.1 section 3).

KernelEx-NG changes and additions
  include/wine/debug.h  replaced: Wine's debug channels compile to nothing (no Wine runtime on Windows 98)
  kx/kxwine.h           force-included: Wine build macros, COBJMACROS, ARRAY_SIZE, GetTransform/GetFileSizeEx mapping
  kx/kxcompat.c         GetTransform(hdc, 0x204) built from the world transform and the window/viewport mapping (an
                        undocumented GDI32 export Windows 98 lacks); GetFileSizeEx (not in Windows 98's KERNEL32);
                        WICCreateImagingFactory_Proxy / WICConvertBitmapSource load windowscodecs.dll only when it is
                        installed (Wine delay-imports it; a static import would stop gdiplus.dll from loading); the
                        ".buildid" marker KEXSETUP and kexnt use to tell this DLL from Microsoft's
  kx/kxdecode.c         KernelEx-NG's own PNG (zlib inflate from RFC 1950/1951) and BMP decoders from the old stub
                        (GPL 2.0): images still load when Windows has no WIC. JPEG through OleLoadPicture; GIF (first picture,
                        transparency, interlaced) from the GIF89a specification
  kx/kxencode.c         KernelEx-NG's own BMP, PNG, TIFF (PackBits) and baseline JPEG (4:2:0, quality parameter) encoders,
                        from the published formats, used when Windows has no WIC. Without them PowerPoint 2010 saved
                        slides as JPEG or TIFF with 0 bytes. Not written: GIF, several pictures in one file, other
                        encoder parameters (compression, colour depth, rotation)
  src/image.c           encode_image_wic: without WIC, kx_encode_fallback; with an old WIC, PNG no longer fails for an unknown
                        option, and the JPEG quality is passed on. GdipLoadImageFromStream: when Wine's WIC decoder fails, kx_decode_fallback (two marked lines)
  src/graphics.c        Pens in bitmaps and display DCs follow the rule measured on Microsoft's GDI+, with and without
                        PixelOffsetModeHalf / HighQuality (probes/gdipline.c, probes/gdippen.c):
                        - wider than a pixel: draw_wide_path widens the path at the scale of the target (a pen may be
                          narrower than one world unit) and fills the pixels whose centre lies in the outline. Straight
                          pieces are pixel-exact but for single pixels, curves differ in a few pixels.
                        - one pixel: round_line, round_pen_points, round_open_ends. Horizontal and vertical lines are exact;
                          slanted lines and curves through a DC are drawn by GDI and can be one pixel to the side.
                        Not covered: printers and metafiles (still GDI pens; only the offset is applied, not compared with
                        Microsoft's), fills (whole-pixel rounding, no offset), antialiasing (none: full pixels where
                        Microsoft's GDI+ shades the edges), the dash phase of one pixel pens, dashes of one pixel pens in
                        a DC on Windows 98 (GDI draws them solid), inset pens, compound (multiple) lines, round and
                        triangle dash caps, and a transform of zero (nothing is drawn).
                        Coordinates or widths over 1.3 * 10^8 pixels: ValueOverflow in bitmaps, as Microsoft's; in a DC a
                        GDI pen draws something, as before. A path with NaN in it is not drawn.
                        Solid pens fill a DC through PolyPolyline: on Windows 98 a region costs 15 microseconds per
                        rectangle. 300 ellipses of 180 x 150, pen 3: 231 ms (Microsoft's 11, GDI pens 218).
  src/graphicspath.c    Outlines: round line joins; miter joins beyond the limit are clipped, not left out; unfilled custom
                        caps have no least size, filled ones wind the other way (holes in arrows); equal points are left out (they gave NaN); dash patterns with an odd
                        number of entries and the dash offset as Microsoft's. Everything is bounded: a curve gives at most
                        4096 pieces, more than 200000 dash entries in the visible part are drawn as a solid line, and
                        dashes outside the visible part are passed over. List nodes come from blocks (speed)
  src/metafile.c        a pen's dash array is read back; it was left out, and such a pen never ended in Word 2010. Not read:
                        dash cap, compound array, pen transform
  probes/gdipbad.c      runs the cases that hung, each with a time limit
  gen_def.py            gdiplus.spec -> MinGW .def with Wine's ordinals; Wine's 13 "stub" entries answer
                        NotImplemented with the documented argument sizes (GdipPlayTSClientRecord is not exported)

Not available without WIC
  Saving GIF, the further pictures of an animated GIF, and loading TIFF/ICO need Microsoft's WIC package (KEXSETUP can install it).
