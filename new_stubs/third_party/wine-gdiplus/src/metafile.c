/*
 * Copyright (C) 2011 Vincent Povirk for CodeWeavers
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <stdarg.h>
#include <math.h>
#include <assert.h>

#include "windef.h"
#include "winbase.h"
#include "wingdi.h"

#define COBJMACROS
#include "objbase.h"
#include "ocidl.h"
#include "olectl.h"
#include "ole2.h"

#include "winreg.h"
#include "shlwapi.h"

#include "gdiplus.h"
#include "gdiplus_private.h"
#include "wine/debug.h"
#include "wine/list.h"

WINE_DEFAULT_DEBUG_CHANNEL(gdiplus);

HRESULT WINAPI WICCreateImagingFactory_Proxy(UINT, IWICImagingFactory**);

typedef ARGB EmfPlusARGB;

typedef struct EmfPlusPointF
{
    float X;
    float Y;
} EmfPlusPointF;

typedef struct EmfPlusRecordHeader
{
    WORD Type;
    WORD Flags;
    DWORD Size;
    DWORD DataSize;
} EmfPlusRecordHeader;

typedef struct EmfPlusHeader
{
    EmfPlusRecordHeader Header;
    DWORD Version;
    DWORD EmfPlusFlags;
    DWORD LogicalDpiX;
    DWORD LogicalDpiY;
} EmfPlusHeader;

typedef struct EmfPlusClear
{
    EmfPlusRecordHeader Header;
    DWORD Color;
} EmfPlusClear;

typedef struct EmfPlusFillRects
{
    EmfPlusRecordHeader Header;
    DWORD BrushID;
    DWORD Count;
} EmfPlusFillRects;

typedef struct EmfPlusSetClipRect
{
    EmfPlusRecordHeader Header;
    GpRectF ClipRect;
} EmfPlusSetClipRect;

typedef struct EmfPlusSetPageTransform
{
    EmfPlusRecordHeader Header;
    REAL PageScale;
} EmfPlusSetPageTransform;

typedef struct EmfPlusRect
{
    SHORT X;
    SHORT Y;
    SHORT Width;
    SHORT Height;
} EmfPlusRect;

typedef struct EmfPlusSetWorldTransform
{
    EmfPlusRecordHeader Header;
    REAL MatrixData[6];
} EmfPlusSetWorldTransform;

typedef struct EmfPlusScaleWorldTransform
{
    EmfPlusRecordHeader Header;
    REAL Sx;
    REAL Sy;
} EmfPlusScaleWorldTransform;

typedef struct EmfPlusMultiplyWorldTransform
{
    EmfPlusRecordHeader Header;
    REAL MatrixData[6];
} EmfPlusMultiplyWorldTransform;

typedef struct EmfPlusRotateWorldTransform
{
    EmfPlusRecordHeader Header;
    REAL Angle;
} EmfPlusRotateWorldTransform;

typedef struct EmfPlusTranslateWorldTransform
{
    EmfPlusRecordHeader Header;
    REAL dx;
    REAL dy;
} EmfPlusTranslateWorldTransform;

typedef struct EmfPlusBeginContainer
{
    EmfPlusRecordHeader Header;
    GpRectF DestRect;
    GpRectF SrcRect;
    DWORD StackIndex;
} EmfPlusBeginContainer;

typedef struct EmfPlusContainerRecord
{
    EmfPlusRecordHeader Header;
    DWORD StackIndex;
} EmfPlusContainerRecord;

enum container_type
{
    BEGIN_CONTAINER,
    SAVE_GRAPHICS
};

typedef struct container
{
    struct list entry;
    DWORD id;
    enum container_type type;
    GraphicsContainer state;
    GpMatrix world_transform;
    GpUnit page_unit;
    REAL page_scale;
    GpRegion *clip;
} container;

enum PenDataFlags
{
    PenDataTransform        = 0x0001,
    PenDataStartCap         = 0x0002,
    PenDataEndCap           = 0x0004,
    PenDataJoin             = 0x0008,
    PenDataMiterLimit       = 0x0010,
    PenDataLineStyle        = 0x0020,
    PenDataDashedLineCap    = 0x0040,
    PenDataDashedLineOffset = 0x0080,
    PenDataDashedLine       = 0x0100,
    PenDataNonCenter        = 0x0200,
    PenDataCompoundLine     = 0x0400,
    PenDataCustomStartCap   = 0x0800,
    PenDataCustomEndCap     = 0x1000
};

enum CustomLineCapData
{
    CustomLineCapDataFillPath = 0x1,
    CustomLineCapDataLinePath = 0x2,
};

typedef struct EmfPlusTransformMatrix
{
    REAL TransformMatrix[6];
} EmfPlusTransformMatrix;

enum LineStyle
{
    LineStyleSolid,
    LineStyleDash,
    LineStyleDot,
    LineStyleDashDot,
    LineStyleDashDotDot,
    LineStyleCustom
};

typedef struct EmfPlusDashedLineData
{
    DWORD DashedLineDataSize;
    BYTE data[1];
} EmfPlusDashedLineData;

typedef struct EmfPlusCompoundLineData
{
    DWORD CompoundLineDataSize;
    BYTE data[1];
} EmfPlusCompoundLineData;

typedef struct EmfPlusCustomStartCapData
{
    DWORD CustomStartCapSize;
    BYTE data[1];
} EmfPlusCustomStartCapData;

typedef struct EmfPlusCustomEndCapData
{
    DWORD CustomEndCapSize;
    BYTE data[1];
} EmfPlusCustomEndCapData;

typedef struct EmfPlusPenData
{
    DWORD PenDataFlags;
    DWORD PenUnit;
    REAL PenWidth;
    BYTE OptionalData[1];
} EmfPlusPenData;

enum BrushDataFlags
{
    BrushDataPath             = 1 << 0,
    BrushDataTransform        = 1 << 1,
    BrushDataPresetColors     = 1 << 2,
    BrushDataBlendFactorsH    = 1 << 3,
    BrushDataBlendFactorsV    = 1 << 4,
    BrushDataFocusScales      = 1 << 6,
    BrushDataIsGammaCorrected = 1 << 7,
    BrushDataDoNotTransform   = 1 << 8,
};

typedef struct EmfPlusSolidBrushData
{
    EmfPlusARGB SolidColor;
} EmfPlusSolidBrushData;

typedef struct EmfPlusHatchBrushData
{
    DWORD HatchStyle;
    EmfPlusARGB ForeColor;
    EmfPlusARGB BackColor;
} EmfPlusHatchBrushData;

typedef struct EmfPlusTextureBrushData
{
    DWORD BrushDataFlags;
    INT WrapMode;
    BYTE OptionalData[1];
} EmfPlusTextureBrushData;

typedef struct EmfPlusRectF
{
    float X;
    float Y;
    float Width;
    float Height;
} EmfPlusRectF;

typedef struct EmfPlusLinearGradientBrushData
{
    DWORD BrushDataFlags;
    INT WrapMode;
    EmfPlusRectF RectF;
    EmfPlusARGB StartColor;
    EmfPlusARGB EndColor;
    DWORD Reserved1;
    DWORD Reserved2;
    BYTE OptionalData[1];
} EmfPlusLinearGradientBrushData;

typedef struct EmfPlusBrush
{
    DWORD Version;
    DWORD Type;
    union {
        EmfPlusSolidBrushData solid;
        EmfPlusHatchBrushData hatch;
        EmfPlusTextureBrushData texture;
        EmfPlusLinearGradientBrushData lineargradient;
    } BrushData;
} EmfPlusBrush;

typedef struct EmfPlusCustomLineCapArrowData
{
    REAL Width;
    REAL Height;
    REAL MiddleInset;
    BOOL FillState;
    DWORD LineStartCap;
    DWORD LineEndCap;
    DWORD LineJoin;
    REAL LineMiterLimit;
    REAL WidthScale;
    EmfPlusPointF FillHotSpot;
    EmfPlusPointF LineHotSpot;
} EmfPlusCustomLineCapArrowData;

typedef struct EmfPlusPath
{
    DWORD Version;
    DWORD PathPointCount;
    DWORD PathPointFlags;
    /* PathPoints[] */
    /* PathPointTypes[] */
    /* AlignmentPadding */
    BYTE data[1];
} EmfPlusPath;

typedef struct EmfPlusCustomLineCapDataFillPath
{
    INT FillPathLength;
    /* EmfPlusPath */
    BYTE FillPath[1];
} EmfPlusCustomLineCapDataFillPath;

typedef struct EmfPlusCustomLineCapDataLinePath
{
    INT LinePathLength;
    /* EmfPlusPath */
    BYTE LinePath[1];
} EmfPlusCustomLineCapDataLinePath;

typedef struct EmfPlusCustomLineCapData
{
    DWORD CustomLineCapDataFlags;
    DWORD BaseCap;
    REAL BaseInset;
    DWORD StrokeStartCap;
    DWORD StrokeEndCap;
    DWORD StrokeJoin;
    REAL StrokeMiterLimit;
    REAL WidthScale;
    EmfPlusPointF FillHotSpot;
    EmfPlusPointF LineHotSpot;
    /* EmfPlusCustomLineCapDataFillPath */
    /* EmfPlusCustomLineCapDataLinePath */
    BYTE OptionalData[1];
} EmfPlusCustomLineCapData;

typedef struct EmfPlusCustomLineCap
{
    DWORD Version;
    DWORD Type;
    /* EmfPlusCustomLineCapArrowData */
    /* EmfPlusCustomLineCapData */
    BYTE CustomLineCapData[1];
} EmfPlusCustomLineCap;

typedef struct EmfPlusPen
{
    DWORD Version;
    DWORD Type;
    /* EmfPlusPenData */
    /* EmfPlusBrush */
    BYTE data[1];
} EmfPlusPen;

typedef struct EmfPlusRegionNodePath
{
    DWORD RegionNodePathLength;
    EmfPlusPath RegionNodePath;
} EmfPlusRegionNodePath;

typedef struct EmfPlusRegion
{
    DWORD Version;
    DWORD RegionNodeCount;
    BYTE RegionNode[1];
} EmfPlusRegion;

typedef struct EmfPlusPalette
{
    DWORD PaletteStyleFlags;
    DWORD PaletteCount;
    BYTE PaletteEntries[1];
} EmfPlusPalette;

typedef enum
{
    BitmapDataTypePixel,
    BitmapDataTypeCompressed,
} BitmapDataType;

typedef struct EmfPlusBitmap
{
    DWORD Width;
    DWORD Height;
    DWORD Stride;
    DWORD PixelFormat;
    DWORD Type;
    BYTE BitmapData[1];
} EmfPlusBitmap;

typedef struct EmfPlusMetafile
{
    DWORD Type;
    DWORD MetafileDataSize;
    BYTE MetafileData[1];
} EmfPlusMetafile;

typedef enum ImageDataType
{
    ImageDataTypeUnknown,
    ImageDataTypeBitmap,
    ImageDataTypeMetafile,
} ImageDataType;

typedef struct EmfPlusImage
{
    DWORD Version;
    ImageDataType Type;
    union
    {
        EmfPlusBitmap bitmap;
        EmfPlusMetafile metafile;
    } ImageData;
} EmfPlusImage;

typedef struct EmfPlusImageAttributes
{
    DWORD Version;
    DWORD Reserved1;
    DWORD WrapMode;
    EmfPlusARGB ClampColor;
    DWORD ObjectClamp;
    DWORD Reserved2;
} EmfPlusImageAttributes;

typedef struct EmfPlusFont
{
    DWORD Version;
    float EmSize;
    DWORD SizeUnit;
    DWORD FontStyleFlags;
    DWORD Reserved;
    DWORD Length;
    WCHAR FamilyName[1];
} EmfPlusFont;

typedef struct EmfPlusObject
{
    EmfPlusRecordHeader Header;
    union
    {
        EmfPlusBrush brush;
        EmfPlusPen pen;
        EmfPlusPath path;
        EmfPlusRegion region;
        EmfPlusImage image;
        EmfPlusImageAttributes image_attributes;
        EmfPlusFont font;
    } ObjectData;
} EmfPlusObject;

typedef struct EmfPlusPointR7
{
    BYTE X;
    BYTE Y;
} EmfPlusPointR7;

typedef struct EmfPlusPoint
{
    short X;
    short Y;
} EmfPlusPoint;

typedef struct EmfPlusDrawImage
{
    EmfPlusRecordHeader Header;
    DWORD ImageAttributesID;
    DWORD SrcUnit;
    EmfPlusRectF SrcRect;
    union
    {
        EmfPlusRect rect;
        EmfPlusRectF rectF;
    } RectData;
} EmfPlusDrawImage;

typedef struct EmfPlusDrawImagePoints
{
    EmfPlusRecordHeader Header;
    DWORD ImageAttributesID;
    DWORD SrcUnit;
    EmfPlusRectF SrcRect;
    DWORD count;
    union
    {
        EmfPlusPointR7 pointsR[3];
        EmfPlusPoint points[3];
        EmfPlusPointF pointsF[3];
    } PointData;
} EmfPlusDrawImagePoints;

typedef struct EmfPlusDrawPath
{
    EmfPlusRecordHeader Header;
    DWORD PenId;
} EmfPlusDrawPath;

typedef struct EmfPlusDrawArc
{
    EmfPlusRecordHeader Header;
    float StartAngle;
    float SweepAngle;
    union
    {
        EmfPlusRect rect;
        EmfPlusRectF rectF;
    } RectData;
} EmfPlusDrawArc;

typedef struct EmfPlusDrawEllipse
{
    EmfPlusRecordHeader Header;
    union
    {
        EmfPlusRect rect;
        EmfPlusRectF rectF;
    } RectData;
} EmfPlusDrawEllipse;

typedef struct EmfPlusDrawPie
{
    EmfPlusRecordHeader Header;
    float StartAngle;
    float SweepAngle;
    union
    {
        EmfPlusRect rect;
        EmfPlusRectF rectF;
    } RectData;
} EmfPlusDrawPie;

typedef struct EmfPlusDrawRects
{
    EmfPlusRecordHeader Header;
    DWORD Count;
    union
    {
        EmfPlusRect rect[1];
        EmfPlusRectF rectF[1];
    } RectData;
} EmfPlusDrawRects;

typedef struct EmfPlusFillPath
{
    EmfPlusRecordHeader Header;
    union
    {
        DWORD BrushId;
        EmfPlusARGB Color;
    } data;
} EmfPlusFillPath;

typedef struct EmfPlusFillClosedCurve
{
    EmfPlusRecordHeader Header;
    DWORD BrushId;
    float Tension;
    DWORD Count;
    union
    {
        EmfPlusPointR7 pointsR[1];
        EmfPlusPoint points[1];
        EmfPlusPointF pointsF[1];
    } PointData;
} EmfPlusFillClosedCurve;

typedef struct EmfPlusFillEllipse
{
    EmfPlusRecordHeader Header;
    DWORD BrushId;
    union
    {
        EmfPlusRect rect;
        EmfPlusRectF rectF;
    } RectData;
} EmfPlusFillEllipse;

typedef struct EmfPlusFillPie
{
    EmfPlusRecordHeader Header;
    DWORD BrushId;
    float StartAngle;
    float SweepAngle;
    union
    {
        EmfPlusRect rect;
        EmfPlusRectF rectF;
    } RectData;
} EmfPlusFillPie;

typedef struct EmfPlusDrawDriverString
{
    EmfPlusRecordHeader Header;
    union
    {
        DWORD BrushId;
        ARGB Color;
    } brush;
    DWORD DriverStringOptionsFlags;
    DWORD MatrixPresent;
    DWORD GlyphCount;
    BYTE VariableData[1];
} EmfPlusDrawDriverString;

typedef struct EmfPlusFillRegion
{
    EmfPlusRecordHeader Header;
    union
    {
        DWORD BrushId;
        EmfPlusARGB Color;
    } data;
} EmfPlusFillRegion;

typedef struct EmfPlusOffsetClip
{
    EmfPlusRecordHeader Header;
    float dx;
    float dy;
} EmfPlusOffsetClip;

typedef struct EmfPlusSetRenderingOrigin
{
    EmfPlusRecordHeader Header;
    INT x;
    INT y;
} EmfPlusSetRenderingOrigin;

static void metafile_free_object_table_entry(GpMetafile *metafile, BYTE id)
{
    struct emfplus_object *object = &metafile->objtable[id];

    switch (object->type)
    {
    case ObjectTypeInvalid:
        break;
    case ObjectTypeBrush:
        GdipDeleteBrush(object->u.brush);
        break;
    case ObjectTypePen:
        GdipDeletePen(object->u.pen);
        break;
    case ObjectTypePath:
        GdipDeletePath(object->u.path);
        break;
    case ObjectTypeRegion:
        GdipDeleteRegion(object->u.region);
        break;
    case ObjectTypeImage:
        GdipDisposeImage(object->u.image);
        break;
    case ObjectTypeFont:
        GdipDeleteFont(object->u.font);
        break;
    case ObjectTypeImageAttributes:
        GdipDisposeImageAttributes(object->u.image_attributes);
        break;
    case ObjectTypeStringFormat:
        GdipDeleteStringFormat(object->u.string_format);
        break;
    default:
        FIXME("not implemented for object type %u.\n", object->type);
        return;
    }

    object->type = ObjectTypeInvalid;
    object->u.object = NULL;
}

void METAFILE_Free(GpMetafile *metafile)
{
    unsigned int i;

    free(metafile->comment_data);
    free(metafile->partial_object);
    DeleteEnhMetaFile(CloseEnhMetaFile(metafile->record_dc));
    if (!metafile->preserve_hemf)
        DeleteEnhMetaFile(metafile->hemf);
    if (metafile->record_graphics)
    {
        WARN("metafile closed while recording\n");
        /* not sure what to do here; for now just prevent the graphics from functioning or using this object */
        metafile->record_graphics->image = NULL;
        metafile->record_graphics->busy = TRUE;
    }

    if (metafile->record_stream)
        IStream_Release(metafile->record_stream);

    for (i = 0; i < ARRAY_SIZE(metafile->objtable); i++)
        metafile_free_object_table_entry(metafile, i);
}

static DWORD METAFILE_AddObjectId(GpMetafile *metafile)
{
    return (metafile->next_object_id++) % EmfPlusObjectTableSize;
}

static GpStatus METAFILE_AllocateRecord(GpMetafile *metafile, EmfPlusRecordType record_type,
        DWORD size, void **result)
{
    DWORD size_needed;
    EmfPlusRecordHeader *record;

    if (!metafile->comment_data_size)
    {
        DWORD data_size = max(256, size * 2 + 4);
        metafile->comment_data = calloc(1, data_size);

        if (!metafile->comment_data)
            return OutOfMemory;

        memcpy(metafile->comment_data, "EMF+", 4);

        metafile->comment_data_size = data_size;
        metafile->comment_data_length = 4;
    }

    size_needed = size + metafile->comment_data_length;

    if (size_needed > metafile->comment_data_size)
    {
        DWORD data_size = size_needed * 2;
        BYTE *new_data = calloc(1, data_size);

        if (!new_data)
            return OutOfMemory;

        memcpy(new_data, metafile->comment_data, metafile->comment_data_length);

        metafile->comment_data_size = data_size;
        free(metafile->comment_data);
        metafile->comment_data = new_data;
    }

    *result = metafile->comment_data + metafile->comment_data_length;
    metafile->comment_data_length += size;

    record = (EmfPlusRecordHeader*)*result;
    record->Type = record_type;
    record->Flags = 0;
    record->Size = size;
    record->DataSize = size - sizeof(EmfPlusRecordHeader);

    return Ok;
}

static void METAFILE_RemoveLastRecord(GpMetafile *metafile, EmfPlusRecordHeader *record)
{
    assert(metafile->comment_data + metafile->comment_data_length == (BYTE*)record + record->Size);
    metafile->comment_data_length -=  record->Size;
}

static void METAFILE_WriteRecords(GpMetafile *metafile)
{
    if (metafile->comment_data_length > 4)
    {
        GdiComment(metafile->record_dc, metafile->comment_data_length, metafile->comment_data);
        metafile->comment_data_length = 4;
    }
}

static GpStatus METAFILE_WriteHeader(GpMetafile *metafile, HDC hdc)
{
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusHeader *header;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeHeader, sizeof(EmfPlusHeader), (void**)&header);
        if (stat != Ok)
            return stat;

        if (metafile->metafile_type == MetafileTypeEmfPlusDual)
            header->Header.Flags = 1;

        header->Version = VERSION_MAGIC2;

        if (GetDeviceCaps(hdc, TECHNOLOGY) == DT_RASDISPLAY)
            header->EmfPlusFlags = 1;
        else
            header->EmfPlusFlags = 0;

        header->LogicalDpiX = GetDeviceCaps(hdc, LOGPIXELSX);
        header->LogicalDpiY = GetDeviceCaps(hdc, LOGPIXELSY);

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

static GpStatus METAFILE_WriteEndOfFile(GpMetafile *metafile)
{
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusRecordHeader *record;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeEndOfFile, sizeof(EmfPlusRecordHeader), (void**)&record);
        if (stat != Ok)
            return stat;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus WINGDIPAPI GdipRecordMetafile(HDC hdc, EmfType type, GDIPCONST GpRectF *frameRect,
                                       MetafileFrameUnit frameUnit, GDIPCONST WCHAR *desc, GpMetafile **metafile)
{

    TRACE("(%p %d %s %d %p %p)\n", hdc, type, debugstr_rectf(frameRect), frameUnit, desc, metafile);

    return GdipRecordMetafileFileName(NULL, hdc, type, frameRect, frameUnit, desc, metafile);
}

/*****************************************************************************
 * GdipRecordMetafileI [GDIPLUS.@]
 */
GpStatus WINGDIPAPI GdipRecordMetafileI(HDC hdc, EmfType type, GDIPCONST GpRect *frameRect,
                                        MetafileFrameUnit frameUnit, GDIPCONST WCHAR *desc, GpMetafile **metafile)
{
    GpRectF frameRectF, *pFrameRectF;

    TRACE("(%p %d %p %d %p %p)\n", hdc, type, frameRect, frameUnit, desc, metafile);

    if (frameRect)
    {
        set_rect(&frameRectF, frameRect->X, frameRect->Y, frameRect->Width, frameRect->Height);
        pFrameRectF = &frameRectF;
    }
    else
        pFrameRectF = NULL;

    return GdipRecordMetafile(hdc, type, pFrameRectF, frameUnit, desc, metafile);
}

GpStatus WINGDIPAPI GdipRecordMetafileStreamI(IStream *stream, HDC hdc, EmfType type, GDIPCONST GpRect *frameRect,
                                        MetafileFrameUnit frameUnit, GDIPCONST WCHAR *desc, GpMetafile **metafile)
{
    GpRectF frameRectF, *pFrameRectF;

    TRACE("(%p %p %d %p %d %p %p)\n", stream, hdc, type, frameRect, frameUnit, desc, metafile);

    if (frameRect)
    {
        set_rect(&frameRectF, frameRect->X, frameRect->Y, frameRect->Width, frameRect->Height);
        pFrameRectF = &frameRectF;
    }
    else
        pFrameRectF = NULL;

    return GdipRecordMetafileStream(stream, hdc, type, pFrameRectF, frameUnit, desc, metafile);
}

GpStatus WINGDIPAPI GdipRecordMetafileStream(IStream *stream, HDC hdc, EmfType type, GDIPCONST GpRectF *frameRect,
                                        MetafileFrameUnit frameUnit, GDIPCONST WCHAR *desc, GpMetafile **metafile)
{
    GpStatus stat;

    TRACE("(%p %p %d %s %d %p %p)\n", stream, hdc, type, debugstr_rectf(frameRect), frameUnit, desc, metafile);

    if (!stream)
        return InvalidParameter;

    stat = GdipRecordMetafile(hdc, type, frameRect, frameUnit, desc, metafile);

    if (stat == Ok)
    {
        (*metafile)->record_stream = stream;
        IStream_AddRef(stream);
    }

    return stat;
}

static void METAFILE_AdjustFrame(GpMetafile* metafile, const GpPointF *points,
    UINT num_points)
{
    int i;

    if (!metafile->auto_frame || !num_points)
        return;

    if (metafile->auto_frame_max.X < metafile->auto_frame_min.X)
        metafile->auto_frame_max = metafile->auto_frame_min = points[0];

    for (i=0; i<num_points; i++)
    {
        if (points[i].X < metafile->auto_frame_min.X)
            metafile->auto_frame_min.X = points[i].X;
        if (points[i].X > metafile->auto_frame_max.X)
            metafile->auto_frame_max.X = points[i].X;
        if (points[i].Y < metafile->auto_frame_min.Y)
            metafile->auto_frame_min.Y = points[i].Y;
        if (points[i].Y > metafile->auto_frame_max.Y)
            metafile->auto_frame_max.Y = points[i].Y;
    }
}

/* KernelEx-NG (build NEXT): Microsoft's GDI+ counts everything that is drawn, a line with its whole width on both sides
 * (measured, probes/gdipframe.c); only filled rectangles were counted, and PowerPoint 2010 measures its shapes this way */
static void metafile_add_rect(GpMetafile *metafile, const GpRectF *rect, const GpPen *pen)
{
    GpPointF corners[4];
    REAL more = pen ? pen->width : 0.0;

    if (!metafile->auto_frame)
        return;

    corners[0].X = corners[2].X = rect->X - more;
    corners[0].Y = corners[1].Y = rect->Y - more;
    corners[1].X = corners[3].X = rect->X + rect->Width + more;
    corners[2].Y = corners[3].Y = rect->Y + rect->Height + more;
    GdipTransformPoints(metafile->record_graphics, CoordinateSpaceDevice, CoordinateSpaceWorld, corners, 4);
    METAFILE_AdjustFrame(metafile, corners, 4);
}

static void metafile_add_path(GpMetafile *metafile, GpPath *path, const GpPen *pen)
{
    GpRectF rect;

    if (metafile->auto_frame && path->pathdata.Count && GdipGetPathWorldBounds(path, &rect, NULL, NULL) == Ok)
        metafile_add_rect(metafile, &rect, pen);
}

GpStatus METAFILE_GetGraphicsContext(GpMetafile* metafile, GpGraphics **result)
{
    GpStatus stat;

    if (!metafile->record_dc || metafile->record_graphics)
        return InvalidParameter;

    stat = graphics_from_image((GpImage*)metafile, &metafile->record_graphics);

    if (stat == Ok)
    {
        *result = metafile->record_graphics;
        metafile->record_graphics->xres = metafile->logical_dpix;
        metafile->record_graphics->yres = metafile->logical_dpiy;
        metafile->record_graphics->printer_display = metafile->printer_display;
    }

    return stat;
}

GpStatus METAFILE_GetDC(GpMetafile* metafile, HDC *hdc)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusRecordHeader *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeGetDC, sizeof(EmfPlusRecordHeader), (void**)&record);
        if (stat != Ok)
            return stat;

        METAFILE_WriteRecords(metafile);
    }

    *hdc = metafile->record_dc;

    return Ok;
}

GpStatus METAFILE_GraphicsClear(GpMetafile* metafile, ARGB color)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusClear *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeClear, sizeof(EmfPlusClear), (void**)&record);
        if (stat != Ok)
            return stat;

        record->Color = color;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

static BOOL is_integer_rect(const GpRectF *rect)
{
    SHORT x, y, width, height;
    x = rect->X;
    y = rect->Y;
    width = rect->Width;
    height = rect->Height;
    if (rect->X != (REAL)x || rect->Y != (REAL)y ||
        rect->Width != (REAL)width || rect->Height != (REAL)height)
        return FALSE;
    return TRUE;
}

static void put_data(BYTE **to, UINT *size, const void *data, UINT count)
{
    if (*to)
    {
        memcpy(*to, data, count);
        *to += count;
    }
    *size += count;
}

/* KernelEx-NG (build NEXT): shapes with such a fill were missing in a recording, without an error. The layout is the one of
 * [MS-EMFPLUS] 2.2.2.29 that metafile_deserialize_path_gradient() reads. "to" may be NULL; returns the size. */
static UINT write_path_gradient(const GpPathGradient *grad, BYTE *to)
{
    const BOOL preset = grad->pblendcount > 1 && grad->pblendcolor && grad->pblendpos;
    const BOOL blend = !preset && grad->blendcount > 1 && grad->blendfac && grad->blendpos;
    const BOOL focus = grad->focus.X != 0.0 || grad->focus.Y != 0.0;
    BOOL identity = TRUE;
    DWORD head[5], value;
    UINT size = 0;

    GdipIsMatrixIdentity(&grad->transform, &identity);
    head[0] = BrushDataPath | (identity ? 0 : BrushDataTransform) | (preset ? BrushDataPresetColors : 0) |
        (blend ? BrushDataBlendFactorsH : 0) | (focus ? BrushDataFocusScales : 0) | (grad->gamma ? BrushDataIsGammaCorrected : 0);
    head[1] = grad->wrap;
    head[2] = grad->centercolor;
    memcpy(&head[3], &grad->center, 2 * sizeof(float));
    put_data(&to, &size, head, sizeof(head));

    value = grad->surroundcolorcount;
    put_data(&to, &size, &value, sizeof(value));
    put_data(&to, &size, grad->surroundcolors, value * sizeof(ARGB));

    value = write_path_data(grad->path, NULL);
    put_data(&to, &size, &value, sizeof(value));
    if (to)
    {
        write_path_data(grad->path, to);
        to += value;
    }
    size += value;

    if (!identity)
        put_data(&to, &size, &grad->transform, sizeof(grad->transform));
    if (preset || blend)
    {
        value = preset ? grad->pblendcount : grad->blendcount;
        put_data(&to, &size, &value, sizeof(value));
        put_data(&to, &size, preset ? grad->pblendpos : grad->blendpos, value * sizeof(REAL));
        put_data(&to, &size, preset ? (const void *)grad->pblendcolor : grad->blendfac, value * sizeof(DWORD));
    }
    if (focus)
    {
        value = 2;
        put_data(&to, &size, &value, sizeof(value));
        put_data(&to, &size, &grad->focus, 2 * sizeof(REAL));
    }
    return size;
}

static GpStatus METAFILE_PrepareBrushData(GDIPCONST GpBrush *brush, DWORD *size)
{
    switch (brush->bt)
    {
    case BrushTypeSolidColor:
        *size = FIELD_OFFSET(EmfPlusBrush, BrushData) + sizeof(EmfPlusSolidBrushData);
        break;
    case BrushTypeHatchFill:
        *size = FIELD_OFFSET(EmfPlusBrush, BrushData) + sizeof(EmfPlusHatchBrushData);
        break;
    case BrushTypeLinearGradient:
    {
        BOOL ignore_xform;
        GpLineGradient *gradient = (GpLineGradient*)brush;

        *size = FIELD_OFFSET(EmfPlusBrush, BrushData.lineargradient.OptionalData);

        GdipIsMatrixIdentity(&gradient->transform, &ignore_xform);
        if (!ignore_xform)
            *size += sizeof(gradient->transform);

        if (gradient->pblendcount > 1 && gradient->pblendcolor && gradient->pblendpos)
            *size += sizeof(DWORD) + gradient->pblendcount *
                (sizeof(*gradient->pblendcolor) + sizeof(*gradient->pblendpos));
        else if (gradient->blendcount > 1 && gradient->blendfac && gradient->blendpos)
            *size += sizeof(DWORD) + gradient->blendcount *
                (sizeof(*gradient->blendfac) + sizeof(*gradient->blendpos));

        break;
    }
    case BrushTypePathGradient:   /* KernelEx-NG (build NEXT) */
        *size = FIELD_OFFSET(EmfPlusBrush, BrushData) + write_path_gradient((const GpPathGradient *)brush, NULL);
        break;
    default:
        FIXME("unsupported brush type: %d\n", brush->bt);
        return NotImplemented;
    }

    return Ok;
}

static void METAFILE_FillBrushData(GDIPCONST GpBrush *brush, EmfPlusBrush *data)
{
    data->Version = VERSION_MAGIC2;
    data->Type = brush->bt;

    switch (brush->bt)
    {
    case BrushTypeSolidColor:
    {
        GpSolidFill *solid = (GpSolidFill *)brush;
        data->BrushData.solid.SolidColor = solid->color;
        break;
    }
    case BrushTypeHatchFill:
    {
        GpHatch *hatch = (GpHatch *)brush;
        data->BrushData.hatch.HatchStyle = hatch->hatchstyle;
        data->BrushData.hatch.ForeColor = hatch->forecol;
        data->BrushData.hatch.BackColor = hatch->backcol;
        break;
    }
    case BrushTypeLinearGradient:
    {
        BYTE *cursor;
        BOOL ignore_xform;
        GpLineGradient *gradient = (GpLineGradient*)brush;

        data->BrushData.lineargradient.BrushDataFlags = 0;
        data->BrushData.lineargradient.WrapMode = gradient->wrap;
        data->BrushData.lineargradient.RectF.X = gradient->rect.X;
        data->BrushData.lineargradient.RectF.Y = gradient->rect.Y;
        data->BrushData.lineargradient.RectF.Width = gradient->rect.Width;
        data->BrushData.lineargradient.RectF.Height = gradient->rect.Height;
        data->BrushData.lineargradient.StartColor = gradient->startcolor;
        data->BrushData.lineargradient.EndColor = gradient->endcolor;
        data->BrushData.lineargradient.Reserved1 = gradient->startcolor;
        data->BrushData.lineargradient.Reserved2 = gradient->endcolor;

        if (gradient->gamma)
            data->BrushData.lineargradient.BrushDataFlags |= BrushDataIsGammaCorrected;

        cursor = &data->BrushData.lineargradient.OptionalData[0];

        GdipIsMatrixIdentity(&gradient->transform, &ignore_xform);
        if (!ignore_xform)
        {
            data->BrushData.lineargradient.BrushDataFlags |= BrushDataTransform;
            memcpy(cursor, &gradient->transform, sizeof(gradient->transform));
            cursor += sizeof(gradient->transform);
        }

        if (gradient->pblendcount > 1 && gradient->pblendcolor && gradient->pblendpos)
        {
            const DWORD count = gradient->pblendcount;

            data->BrushData.lineargradient.BrushDataFlags |= BrushDataPresetColors;

            memcpy(cursor, &count, sizeof(count));
            cursor += sizeof(count);

            memcpy(cursor, gradient->pblendpos, count * sizeof(*gradient->pblendpos));
            cursor += count * sizeof(*gradient->pblendpos);

            memcpy(cursor, gradient->pblendcolor, count * sizeof(*gradient->pblendcolor));
        }
        else if (gradient->blendcount > 1 && gradient->blendfac && gradient->blendpos)
        {
            const DWORD count = gradient->blendcount;

            data->BrushData.lineargradient.BrushDataFlags |= BrushDataBlendFactorsH;

            memcpy(cursor, &count, sizeof(count));
            cursor += sizeof(count);

            memcpy(cursor, gradient->blendpos, count * sizeof(*gradient->blendpos));
            cursor += count * sizeof(*gradient->blendpos);

            memcpy(cursor, gradient->blendfac, count * sizeof(*gradient->blendfac));
        }

        break;
    }
    case BrushTypePathGradient:   /* KernelEx-NG (build NEXT) */
        write_path_gradient((const GpPathGradient *)brush, (BYTE *)&data->BrushData);
        break;
    default:
        FIXME("unsupported brush type: %d\n", brush->bt);
    }
}

static void METAFILE_PrepareCustomLineCapData(GDIPCONST GpCustomLineCap *cap, DWORD *ret_cap_size,
                                              DWORD *ret_cap_data_size, DWORD *ret_path_size)
{
    DWORD cap_size, path_size = 0;

    /* EmfPlusCustomStartCapData */
    cap_size = FIELD_OFFSET(EmfPlusCustomStartCapData, data);
    /*   -> EmfPlusCustomLineCap */
    cap_size += FIELD_OFFSET(EmfPlusCustomLineCap, CustomLineCapData);
    /*      -> EmfPlusCustomLineCapArrowData */
    if (cap->type == CustomLineCapTypeAdjustableArrow)
        cap_size += sizeof(EmfPlusCustomLineCapArrowData);
    /*      -> EmfPlusCustomLineCapData */
    else
    {
        /*     -> EmfPlusCustomLineCapOptionalData */
        cap_size += FIELD_OFFSET(EmfPlusCustomLineCapData, OptionalData);
        if (cap->fill)
            /*    -> EmfPlusCustomLineCapDataFillPath */
            cap_size += FIELD_OFFSET(EmfPlusCustomLineCapDataFillPath, FillPath);
        else
            /*    -> EmfPlusCustomLineCapDataLinePath */
            cap_size += FIELD_OFFSET(EmfPlusCustomLineCapDataLinePath, LinePath);

        /*           -> EmfPlusPath in EmfPlusCustomLineCapDataFillPath and EmfPlusCustomLineCapDataLinePath */
        path_size = FIELD_OFFSET(EmfPlusPath, data);
        path_size += sizeof(PointF) * cap->pathdata.Count;
        path_size += sizeof(BYTE) * cap->pathdata.Count;
        path_size = (path_size + 3) & ~3;

        cap_size += path_size;
    }

    *ret_cap_size = cap_size;
    *ret_cap_data_size = cap_size - FIELD_OFFSET(EmfPlusCustomStartCapData, data);
    *ret_path_size = path_size;
}

static void METAFILE_FillCustomLineCapData(GDIPCONST GpCustomLineCap *cap, BYTE *ptr,
                                           REAL line_miter_limit, DWORD data_size, DWORD path_size)
{
    EmfPlusCustomStartCapData *cap_data;
    EmfPlusCustomLineCap *line_cap;
    DWORD i;

    cap_data = (EmfPlusCustomStartCapData *)ptr;
    cap_data->CustomStartCapSize = data_size;
    i = FIELD_OFFSET(EmfPlusCustomStartCapData, data);

    line_cap = (EmfPlusCustomLineCap *)(ptr + i);
    line_cap->Version = VERSION_MAGIC2;
    line_cap->Type = cap->type;
    i += FIELD_OFFSET(EmfPlusCustomLineCap, CustomLineCapData);

    if (cap->type == CustomLineCapTypeAdjustableArrow)
    {
        EmfPlusCustomLineCapArrowData *arrow_data;
        GpAdjustableArrowCap *arrow_cap;

        arrow_data = (EmfPlusCustomLineCapArrowData *)(ptr + i);
        arrow_cap = (GpAdjustableArrowCap *)cap;
        arrow_data->Width = arrow_cap->width;
        arrow_data->Height = arrow_cap->height;
        arrow_data->MiddleInset = arrow_cap->middle_inset;
        arrow_data->FillState = arrow_cap->cap.fill;
        arrow_data->LineStartCap = arrow_cap->cap.strokeStartCap;
        arrow_data->LineEndCap = arrow_cap->cap.strokeEndCap;
        arrow_data->LineJoin = arrow_cap->cap.join;
        arrow_data->LineMiterLimit = line_miter_limit;
        arrow_data->WidthScale = arrow_cap->cap.scale;
        arrow_data->FillHotSpot.X = 0;
        arrow_data->FillHotSpot.Y = 0;
        arrow_data->LineHotSpot.X = 0;
        arrow_data->LineHotSpot.Y = 0;
    }
    else
    {
        EmfPlusCustomLineCapData *line_cap_data = (EmfPlusCustomLineCapData *)(ptr + i);
        EmfPlusPath *path;

        if (cap->fill)
            line_cap_data->CustomLineCapDataFlags = CustomLineCapDataFillPath;
        else
            line_cap_data->CustomLineCapDataFlags = CustomLineCapDataLinePath;
        line_cap_data->BaseCap = cap->basecap;
        line_cap_data->BaseInset = cap->inset;
        line_cap_data->StrokeStartCap = cap->strokeStartCap;
        line_cap_data->StrokeEndCap = cap->strokeEndCap;
        line_cap_data->StrokeJoin = cap->join;
        line_cap_data->StrokeMiterLimit = line_miter_limit;
        line_cap_data->WidthScale = cap->scale;
        line_cap_data->FillHotSpot.X = 0;
        line_cap_data->FillHotSpot.Y = 0;
        line_cap_data->LineHotSpot.X = 0;
        line_cap_data->LineHotSpot.Y = 0;
        i += FIELD_OFFSET(EmfPlusCustomLineCapData, OptionalData);

        if (cap->fill)
        {
            EmfPlusCustomLineCapDataFillPath *fill_path = (EmfPlusCustomLineCapDataFillPath *)(ptr + i);
            fill_path->FillPathLength = path_size;
            i += FIELD_OFFSET(EmfPlusCustomLineCapDataFillPath, FillPath);
        }
        else
        {
            EmfPlusCustomLineCapDataLinePath *line_path = (EmfPlusCustomLineCapDataLinePath *)(ptr + i);
            line_path->LinePathLength = path_size;
            i += FIELD_OFFSET(EmfPlusCustomLineCapDataLinePath, LinePath);
        }

        path = (EmfPlusPath *)(ptr + i);
        path->Version = VERSION_MAGIC2;
        path->PathPointCount = cap->pathdata.Count;
        path->PathPointFlags = 0;
        i += FIELD_OFFSET(EmfPlusPath, data);
        memcpy(ptr + i, cap->pathdata.Points, cap->pathdata.Count * sizeof(PointF));
        i += cap->pathdata.Count * sizeof(PointF);
        memcpy(ptr + i, cap->pathdata.Types, cap->pathdata.Count * sizeof(BYTE));
    }
}

static GpStatus METAFILE_AddBrushObject(GpMetafile *metafile, GDIPCONST GpBrush *brush, DWORD *id)
{
    EmfPlusObject *object_record;
    GpStatus stat;
    DWORD size;

    *id = -1;
    if (metafile->metafile_type != MetafileTypeEmfPlusOnly && metafile->metafile_type != MetafileTypeEmfPlusDual)
        return Ok;

    stat = METAFILE_PrepareBrushData(brush, &size);
    if (stat != Ok) return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeObject,
        FIELD_OFFSET(EmfPlusObject, ObjectData) + size, (void**)&object_record);
    if (stat != Ok) return stat;

    *id = METAFILE_AddObjectId(metafile);
    object_record->Header.Flags = *id | ObjectTypeBrush << 8;
    METAFILE_FillBrushData(brush, &object_record->ObjectData.brush);
    return Ok;
}

GpStatus METAFILE_FillRectangles(GpMetafile* metafile, GpBrush* brush,
    GDIPCONST GpRectF* rects, INT count)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusFillRects *record;
        GpStatus stat;
        BOOL integer_rects = TRUE;
        int i;
        DWORD brushid;
        int flags = 0;

        if (brush->bt == BrushTypeSolidColor)
        {
            flags |= 0x8000;
            brushid = ((GpSolidFill*)brush)->color;
        }
        else
        {
            stat = METAFILE_AddBrushObject(metafile, brush, &brushid);
            if (stat != Ok)
                return stat;
        }

        for (i=0; i<count; i++)
        {
            if (!is_integer_rect(&rects[i]))
            {
                integer_rects = FALSE;
                break;
            }
        }

        if (integer_rects)
            flags |= 0x4000;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeFillRects,
            sizeof(EmfPlusFillRects) + count * (integer_rects ? sizeof(EmfPlusRect) : sizeof(GpRectF)),
            (void**)&record);
        if (stat != Ok)
            return stat;

        record->Header.Flags = flags;
        record->BrushID = brushid;
        record->Count = count;

        if (integer_rects)
        {
            EmfPlusRect *record_rects = (EmfPlusRect*)(record+1);
            for (i=0; i<count; i++)
            {
                record_rects[i].X = (SHORT)rects[i].X;
                record_rects[i].Y = (SHORT)rects[i].Y;
                record_rects[i].Width = (SHORT)rects[i].Width;
                record_rects[i].Height = (SHORT)rects[i].Height;
            }
        }
        else
            memcpy(record+1, rects, sizeof(GpRectF) * count);

        METAFILE_WriteRecords(metafile);
    }

    if (metafile->auto_frame)
    {
        GpPointF corners[4];
        int i;

        for (i=0; i<count; i++)
        {
            corners[0].X = rects[i].X;
            corners[0].Y = rects[i].Y;
            corners[1].X = rects[i].X + rects[i].Width;
            corners[1].Y = rects[i].Y;
            corners[2].X = rects[i].X;
            corners[2].Y = rects[i].Y + rects[i].Height;
            corners[3].X = rects[i].X + rects[i].Width;
            corners[3].Y = rects[i].Y + rects[i].Height;

            GdipTransformPoints(metafile->record_graphics, CoordinateSpaceDevice,
                CoordinateSpaceWorld, corners, 4);

            METAFILE_AdjustFrame(metafile, corners, 4);
        }
    }

    return Ok;
}

GpStatus METAFILE_SetClipRect(GpMetafile* metafile, REAL x, REAL y, REAL width, REAL height, CombineMode mode)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusSetClipRect *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeSetClipRect,
                sizeof(EmfPlusSetClipRect), (void **)&record);
        if (stat != Ok)
            return stat;

        record->Header.Flags = (mode & 0xf) << 8;
        record->ClipRect.X = x;
        record->ClipRect.Y = y;
        record->ClipRect.Width = width;
        record->ClipRect.Height = height;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

static GpStatus METAFILE_AddRegionObject(GpMetafile *metafile, GpRegion *region, DWORD *id)
{
    EmfPlusObject *object_record;
    DWORD size;
    GpStatus stat;

    *id = -1;
    if (metafile->metafile_type != MetafileTypeEmfPlusOnly && metafile->metafile_type != MetafileTypeEmfPlusDual)
        return Ok;

    size = write_region_data(region, NULL);
    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeObject,
            FIELD_OFFSET(EmfPlusObject, ObjectData.region) + size, (void**)&object_record);
    if (stat != Ok) return stat;

    *id = METAFILE_AddObjectId(metafile);
    object_record->Header.Flags = *id | ObjectTypeRegion << 8;
    write_region_data(region, &object_record->ObjectData.region);
    return Ok;
}

GpStatus METAFILE_SetClipRegion(GpMetafile* metafile, GpRegion* region, CombineMode mode)
{
    EmfPlusRecordHeader *record;
    DWORD region_id;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AddRegionObject(metafile, region, &region_id);
    if (stat != Ok) return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeSetClipRegion, sizeof(*record), (void**)&record);
    if (stat != Ok) return stat;

    record->Flags = region_id | mode << 8;

    METAFILE_WriteRecords(metafile);
    return Ok;
}

GpStatus METAFILE_SetPageTransform(GpMetafile* metafile, GpUnit unit, REAL scale)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusSetPageTransform *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeSetPageTransform,
            sizeof(EmfPlusSetPageTransform), (void **)&record);
        if (stat != Ok)
            return stat;

        record->Header.Flags = unit;
        record->PageScale = scale;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_SetWorldTransform(GpMetafile* metafile, GDIPCONST GpMatrix* transform)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusSetWorldTransform *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeSetWorldTransform,
            sizeof(EmfPlusSetWorldTransform), (void **)&record);
        if (stat != Ok)
            return stat;

        memcpy(record->MatrixData, transform->matrix, sizeof(record->MatrixData));

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_ScaleWorldTransform(GpMetafile* metafile, REAL sx, REAL sy, MatrixOrder order)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusScaleWorldTransform *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeScaleWorldTransform,
            sizeof(EmfPlusScaleWorldTransform), (void **)&record);
        if (stat != Ok)
            return stat;

        record->Header.Flags = (order == MatrixOrderAppend ? 0x2000 : 0);
        record->Sx = sx;
        record->Sy = sy;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_MultiplyWorldTransform(GpMetafile* metafile, GDIPCONST GpMatrix* matrix, MatrixOrder order)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusMultiplyWorldTransform *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeMultiplyWorldTransform,
            sizeof(EmfPlusMultiplyWorldTransform), (void **)&record);
        if (stat != Ok)
            return stat;

        record->Header.Flags = (order == MatrixOrderAppend ? 0x2000 : 0);
        memcpy(record->MatrixData, matrix->matrix, sizeof(record->MatrixData));

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_RotateWorldTransform(GpMetafile* metafile, REAL angle, MatrixOrder order)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusRotateWorldTransform *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeRotateWorldTransform,
            sizeof(EmfPlusRotateWorldTransform), (void **)&record);
        if (stat != Ok)
            return stat;

        record->Header.Flags = (order == MatrixOrderAppend ? 0x2000 : 0);
        record->Angle = angle;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_TranslateWorldTransform(GpMetafile* metafile, REAL dx, REAL dy, MatrixOrder order)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusTranslateWorldTransform *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeTranslateWorldTransform,
            sizeof(EmfPlusTranslateWorldTransform), (void **)&record);
        if (stat != Ok)
            return stat;

        record->Header.Flags = (order == MatrixOrderAppend ? 0x2000 : 0);
        record->dx = dx;
        record->dy = dy;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_ResetWorldTransform(GpMetafile* metafile)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusRecordHeader *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeResetWorldTransform,
            sizeof(EmfPlusRecordHeader), (void **)&record);
        if (stat != Ok)
            return stat;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_BeginContainer(GpMetafile* metafile, GDIPCONST GpRectF *dstrect,
    GDIPCONST GpRectF *srcrect, GpUnit unit, DWORD StackIndex)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusBeginContainer *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeBeginContainer, sizeof(*record), (void**)&record);
        if (stat != Ok)
            return stat;

        record->Header.Flags = unit & 0xff;
        record->DestRect = *dstrect;
        record->SrcRect = *srcrect;
        record->StackIndex = StackIndex;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_BeginContainerNoParams(GpMetafile* metafile, DWORD StackIndex)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusContainerRecord *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeBeginContainerNoParams,
            sizeof(EmfPlusContainerRecord), (void **)&record);
        if (stat != Ok)
            return stat;

        record->StackIndex = StackIndex;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_EndContainer(GpMetafile* metafile, DWORD StackIndex)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusContainerRecord *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeEndContainer,
            sizeof(EmfPlusContainerRecord), (void **)&record);
        if (stat != Ok)
            return stat;

        record->StackIndex = StackIndex;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_SaveGraphics(GpMetafile* metafile, DWORD StackIndex)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusContainerRecord *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeSave,
            sizeof(EmfPlusContainerRecord), (void **)&record);
        if (stat != Ok)
            return stat;

        record->StackIndex = StackIndex;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_RestoreGraphics(GpMetafile* metafile, DWORD StackIndex)
{
    if (metafile->metafile_type == MetafileTypeEmfPlusOnly || metafile->metafile_type == MetafileTypeEmfPlusDual)
    {
        EmfPlusContainerRecord *record;
        GpStatus stat;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeRestore,
            sizeof(EmfPlusContainerRecord), (void **)&record);
        if (stat != Ok)
            return stat;

        record->StackIndex = StackIndex;

        METAFILE_WriteRecords(metafile);
    }

    return Ok;
}

GpStatus METAFILE_ReleaseDC(GpMetafile* metafile, HDC hdc)
{
    if (hdc != metafile->record_dc)
        return InvalidParameter;

    return Ok;
}

/* KernelEx-NG (build NEXT): the frame in pixels, not rounded; it includes its last pixel */
static void metafile_set_bounds(GpMetafile *metafile, const MetafileHeader *header)
{
    const RECTL *frame = &header->EmfHeader.rclFrame;

    metafile->bounds.X = (REAL)frame->left / 2540.0 * header->DpiX;
    metafile->bounds.Y = (REAL)frame->top / 2540.0 * header->DpiY;
    metafile->bounds.Width = (REAL)(frame->right - frame->left) / 2540.0 * header->DpiX + 1.0;
    metafile->bounds.Height = (REAL)(frame->bottom - frame->top) / 2540.0 * header->DpiY + 1.0;
}

GpStatus METAFILE_GraphicsDeleted(GpMetafile* metafile)
{
    GpStatus stat;

    stat = METAFILE_WriteEndOfFile(metafile);
    metafile->record_graphics = NULL;

    metafile->hemf = CloseEnhMetaFile(metafile->record_dc);
    metafile->record_dc = NULL;

    free(metafile->comment_data);
    metafile->comment_data = NULL;
    metafile->comment_data_size = 0;

    if (stat == Ok)
    {
        MetafileHeader header;

        stat = GdipGetMetafileHeaderFromEmf(metafile->hemf, &header);
        if (stat == Ok && metafile->auto_frame &&
            metafile->auto_frame_max.X >= metafile->auto_frame_min.X)
        {
            RECTL bounds_rc, gdi_bounds_rc;
            REAL x_scale = 2540.0 / header.DpiX;
            REAL y_scale = 2540.0 / header.DpiY;
            BYTE* buffer;
            UINT buffer_size;

            gdi_bounds_rc = header.EmfHeader.rclBounds;
            if (gdi_bounds_rc.right > gdi_bounds_rc.left &&
                gdi_bounds_rc.bottom > gdi_bounds_rc.top)
            {
                GpPointF *af_min = &metafile->auto_frame_min;
                GpPointF *af_max = &metafile->auto_frame_max;

                af_min->X = fmin(af_min->X, gdi_bounds_rc.left);
                af_min->Y = fmin(af_min->Y, gdi_bounds_rc.top);
                af_max->X = fmax(af_max->X, gdi_bounds_rc.right + 1);
                af_max->Y = fmax(af_max->Y, gdi_bounds_rc.bottom + 1);
            }

            /* KernelEx-NG (build NEXT): whole pixels, the last one included */
            bounds_rc.left = gdip_round(ceilf(metafile->auto_frame_min.X) * x_scale);
            bounds_rc.top = gdip_round(ceilf(metafile->auto_frame_min.Y) * y_scale);
            bounds_rc.right = gdip_round((ceilf(metafile->auto_frame_max.X) - 1.0) * x_scale);
            bounds_rc.bottom = gdip_round((ceilf(metafile->auto_frame_max.Y) - 1.0) * y_scale);

            buffer_size = GetEnhMetaFileBits(metafile->hemf, 0, NULL);
            buffer = malloc(buffer_size);
            if (buffer)
            {
                HENHMETAFILE new_hemf;

                GetEnhMetaFileBits(metafile->hemf, buffer_size, buffer);

                ((ENHMETAHEADER*)buffer)->rclFrame = bounds_rc;

                new_hemf = SetEnhMetaFileBits(buffer_size, buffer);

                if (new_hemf)
                {
                    DeleteEnhMetaFile(metafile->hemf);
                    metafile->hemf = new_hemf;
                }
                else
                    stat = OutOfMemory;

                free(buffer);
            }
            else
                stat = OutOfMemory;

            if (stat == Ok)
                stat = GdipGetMetafileHeaderFromEmf(metafile->hemf, &header);
        }
        if (stat == Ok)
        {
            metafile_set_bounds(metafile, &header);
        }
    }

    if (stat == Ok && metafile->record_stream)
    {
        BYTE *buffer;
        UINT buffer_size;

        buffer_size = GetEnhMetaFileBits(metafile->hemf, 0, NULL);

        buffer = malloc(buffer_size);
        if (buffer)
        {
            HRESULT hr;

            GetEnhMetaFileBits(metafile->hemf, buffer_size, buffer);

            hr = IStream_Write(metafile->record_stream, buffer, buffer_size, NULL);

            if (FAILED(hr))
                stat = hresult_to_status(hr);

            free(buffer);
        }
        else
            stat = OutOfMemory;
    }

    if (metafile->record_stream)
    {
        IStream_Release(metafile->record_stream);
        metafile->record_stream = NULL;
    }

    return stat;
}

GpStatus WINGDIPAPI GdipGetHemfFromMetafile(GpMetafile *metafile, HENHMETAFILE *hEmf)
{
    TRACE("(%p,%p)\n", metafile, hEmf);

    if (!metafile || !hEmf || !metafile->hemf)
        return InvalidParameter;

    *hEmf = metafile->hemf;
    metafile->hemf = NULL;

    return Ok;
}

static void metafile_clip_dc(GpMetafile *metafile, int mode)
{
    HRGN hrgn = NULL;

    if (get_clip_hrgn(metafile->playback_graphics, &hrgn) == Ok && hrgn)
    {
        ExtSelectClipRgn(metafile->playback_dc, hrgn, mode);
        DeleteObject(hrgn);
    }
}

/* KernelEx-NG (build NEXT): what GDI's records select and set stays for the next section of GDI's records, but GDI+ draws with the
 * DC as the program gave it. SaveDC cannot do that: EnumEnhMetaFile has a level of its own on the DC, and RestoreDC in its callback
 * took that one along, so its own RestoreDC took a level of the program (measured, probes/gdipstate.c). */
static void playback_read_state(HDC dc, struct playback_state *s)
{
    static const UINT types[] = { OBJ_PEN, OBJ_BRUSH, OBJ_FONT };
    int i;

    for (i = 0; i < ARRAY_SIZE(s->objects); i++)
        s->objects[i] = GetCurrentObject(dc, types[i]);
    s->text_color = GetTextColor(dc);
    s->bk_color = GetBkColor(dc);
    s->bk_mode = GetBkMode(dc);
    s->align = GetTextAlign(dc);
    s->extra = GetTextCharacterExtra(dc);
    s->rop = GetROP2(dc);
    s->fill = GetPolyFillMode(dc);
    s->stretch = GetStretchBltMode(dc);
    s->arc = GetArcDirection(dc);
    GetMiterLimit(dc, &s->miter);
    GetBrushOrgEx(dc, &s->brush_org);
    GetCurrentPositionEx(dc, &s->position);
    s->map_mode = GetMapMode(dc);
    GetWindowOrgEx(dc, &s->window);
    GetViewportOrgEx(dc, &s->viewport);
    GetWindowExtEx(dc, &s->window_size);
    GetViewportExtEx(dc, &s->viewport_size);
}

static void playback_set_state(HDC dc, const struct playback_state *s)
{
    int i;

    for (i = 0; i < ARRAY_SIZE(s->objects); i++)
        if (s->objects[i])
            SelectObject(dc, s->objects[i]);
    SetTextColor(dc, s->text_color);
    SetBkColor(dc, s->bk_color);
    SetBkMode(dc, s->bk_mode);
    SetTextAlign(dc, s->align);
    SetTextCharacterExtra(dc, s->extra);
    SetROP2(dc, s->rop);
    SetPolyFillMode(dc, s->fill);
    SetStretchBltMode(dc, s->stretch);
    SetArcDirection(dc, s->arc);
    SetMiterLimit(dc, s->miter, NULL);
    SetBrushOrgEx(dc, s->brush_org.x, s->brush_org.y, NULL);
    SetMapMode(dc, s->map_mode);
    SetWindowExtEx(dc, s->window_size.cx, s->window_size.cy, NULL);
    SetViewportExtEx(dc, s->viewport_size.cx, s->viewport_size.cy, NULL);
    SetWindowOrgEx(dc, s->window.x, s->window.y, NULL);
    SetViewportOrgEx(dc, s->viewport.x, s->viewport.y, NULL);
    MoveToEx(dc, s->position.x, s->position.y, NULL);
}

static GpStatus METAFILE_PlaybackGetDC(GpMetafile *metafile)
{
    GpStatus stat = GdipGetDC(metafile->playback_graphics, &metafile->playback_dc);

    if (stat == Ok)
    {
        playback_read_state(metafile->playback_dc, &metafile->program_state);
        metafile->program_clip = CreateRectRgn(0, 0, 0, 0);
        if (metafile->program_clip && GetClipRgn(metafile->playback_dc, metafile->program_clip) != 1)
        {
            DeleteObject(metafile->program_clip);
            metafile->program_clip = NULL;
        }
        /* with the mapping of EnumEnhMetaFile, which is on the DC of the beginning only */
        if (metafile->state_known)
            playback_set_state(metafile->playback_dc, &metafile->record_state);
        /* GDI's records stay inside the destination and the clip of the graphics, too */
        metafile_clip_dc(metafile, RGN_COPY);
    }

    return stat;
}

static void METAFILE_PlaybackReleaseDC(GpMetafile *metafile)
{
    if (metafile->playback_dc)
    {
        playback_read_state(metafile->playback_dc, &metafile->record_state);
        metafile->state_known = TRUE;
        playback_set_state(metafile->playback_dc, &metafile->program_state);
        ExtSelectClipRgn(metafile->playback_dc, metafile->program_clip, RGN_COPY);
        if (metafile->program_clip)
        {
            DeleteObject(metafile->program_clip);
            metafile->program_clip = NULL;
        }
        GdipReleaseDC(metafile->playback_graphics, metafile->playback_dc);
        metafile->playback_dc = NULL;
    }
}

static GpStatus METAFILE_PlaybackUpdateClip(GpMetafile *metafile)
{
    GpStatus stat;
    stat = GdipCombineRegionRegion(metafile->playback_graphics->clip, metafile->base_clip, CombineModeReplace);
    if (stat == Ok)
        stat = GdipCombineRegionRegion(metafile->playback_graphics->clip, metafile->clip, CombineModeIntersect);
    return stat;
}

static GpStatus METAFILE_PlaybackUpdateWorldTransform(GpMetafile *metafile)
{
    GpMatrix *real_transform;
    GpStatus stat;

    stat = GdipCreateMatrix3(&metafile->src_rect, metafile->playback_points, &real_transform);

    if (stat == Ok)
    {
        REAL scale_x = units_to_pixels(1.0, metafile->page_unit, metafile->logical_dpix, metafile->printer_display);
        REAL scale_y = units_to_pixels(1.0, metafile->page_unit, metafile->logical_dpiy, metafile->printer_display);

        if (metafile->page_unit != UnitDisplay)
        {
            scale_x *= metafile->page_scale;
            scale_y *= metafile->page_scale;
        }

        stat = GdipScaleMatrix(real_transform, scale_x, scale_y, MatrixOrderPrepend);

        if (stat == Ok)
            stat = GdipMultiplyMatrix(real_transform, metafile->world_transform, MatrixOrderPrepend);

        if (stat == Ok)
            stat = GdipSetWorldTransform(metafile->playback_graphics, real_transform);

        GdipDeleteMatrix(real_transform);
    }

    return stat;
}

static void metafile_set_object_table_entry(GpMetafile *metafile, BYTE id, BYTE type, void *object)
{
    metafile_free_object_table_entry(metafile, id);
    metafile->objtable[id].type = type;
    metafile->objtable[id].u.object = object;
}

/* KernelEx-NG (build NEXT) */
static GpStatus metafile_create_bitmap(const EmfPlusBitmap *data, const BYTE *bits, GpBitmap **bitmap)
{
    BitmapData lock;
    GpStatus status;
    UINT y;

    /* a row is as long as its points; the last one may end earlier */
    if (((ULONGLONG)data->Width * ((data->PixelFormat >> 8) & 255) + 7) / 8 > data->Stride)
        return InvalidParameter;

    status = GdipCreateBitmapFromScan0(data->Width, data->Height, 0, data->PixelFormat, NULL, bitmap);
    if (status != Ok)
        return status;

    status = GdipBitmapLockBits(*bitmap, NULL, ImageLockModeWrite, data->PixelFormat, &lock);
    if (status != Ok)
    {
        GdipDisposeImage(&(*bitmap)->image);
        *bitmap = NULL;
        return status;
    }
    for (y = 0; y < data->Height; y++)
        memcpy((BYTE *)lock.Scan0 + (INT)y * lock.Stride, bits + y * data->Stride,
            min((UINT)abs(lock.Stride), data->Stride));
    return GdipBitmapUnlockBits(*bitmap, &lock);
}

static GpStatus metafile_deserialize_image(const BYTE *record_data, UINT data_size, GpImage **image)
{
    EmfPlusImage *data = (EmfPlusImage *)record_data;
    GpStatus status;

    *image = NULL;

    if (data_size < FIELD_OFFSET(EmfPlusImage, ImageData))
        return InvalidParameter;
    data_size -= FIELD_OFFSET(EmfPlusImage, ImageData);

    switch (data->Type)
    {
    case ImageDataTypeBitmap:
    {
        EmfPlusBitmap *bitmapdata = &data->ImageData.bitmap;

        if (data_size <= FIELD_OFFSET(EmfPlusBitmap, BitmapData))
            return InvalidParameter;
        data_size -= FIELD_OFFSET(EmfPlusBitmap, BitmapData);

        switch (bitmapdata->Type)
        {
        case BitmapDataTypePixel:
        {
            ColorPalette *palette;
            BYTE *scan0;

            if (bitmapdata->PixelFormat & PixelFormatIndexed)
            {
                EmfPlusPalette *palette_obj = (EmfPlusPalette *)bitmapdata->BitmapData;
                UINT palette_size = FIELD_OFFSET(EmfPlusPalette, PaletteEntries);

                if (data_size <= palette_size)
                    return InvalidParameter;
                if (palette_obj->PaletteCount > 256)
                    return InvalidParameter;
                palette_size += palette_obj->PaletteCount * sizeof(EmfPlusARGB);

                if (data_size < palette_size)
                    return InvalidParameter;
                data_size -= palette_size;

                palette = (ColorPalette *)bitmapdata->BitmapData;
                scan0 = (BYTE *)bitmapdata->BitmapData + palette_size;
            }
            else
            {
                palette = NULL;
                scan0 = bitmapdata->BitmapData;
            }

            if ((INT)bitmapdata->Stride <= 0 || (ULONGLONG)bitmapdata->Height * bitmapdata->Stride > data_size)
                return InvalidParameter;

            /* KernelEx-NG (build NEXT): with a copy of the bits - the record is gone when the picture is drawn */
            status = metafile_create_bitmap(bitmapdata, scan0, (GpBitmap **)image);
            if (status == Ok && palette)
            {
                status = GdipSetImagePalette(*image, palette);
                if (status != Ok)
                {
                    GdipDisposeImage(*image);
                    *image = NULL;
                }
            }
            break;
        }
        case BitmapDataTypeCompressed:
        {
            /* KernelEx-NG (build NEXT): a memory stream of OLE's own instead of WIC's, which Windows 98 often lacks */
            HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, data_size);
            IStream *stream;
            void *copy;

            if (!mem || !(copy = GlobalLock(mem)))
            {
                GlobalFree(mem);
                return OutOfMemory;
            }
            memcpy(copy, bitmapdata->BitmapData, data_size);
            GlobalUnlock(mem);
            if (FAILED(CreateStreamOnHGlobal(mem, TRUE, &stream)))
            {
                GlobalFree(mem);
                return GenericError;
            }
            status = GdipCreateBitmapFromStream(stream, (GpBitmap **)image);
            IStream_Release(stream);
            break;
        }
        default:
            WARN("Invalid bitmap type %ld.\n", bitmapdata->Type);
            return InvalidParameter;
        }
        break;
    }
    case ImageDataTypeMetafile:
    {
        EmfPlusMetafile *metafiledata = &data->ImageData.metafile;

        if (data_size <= FIELD_OFFSET(EmfPlusMetafile, MetafileData))
            return InvalidParameter;
        data_size -= FIELD_OFFSET(EmfPlusMetafile, MetafileData);

        switch (metafiledata->Type) {
        case MetafileTypeEmf:
        case MetafileTypeEmfPlusOnly:
        case MetafileTypeEmfPlusDual:
        {
            HENHMETAFILE hemf;

            hemf = SetEnhMetaFileBits(data_size, metafiledata->MetafileData);

            if (!hemf)
                return GenericError;

            status = GdipCreateMetafileFromEmf(hemf, TRUE, (GpMetafile**)image);

            if (status != Ok)
                DeleteEnhMetaFile(hemf);

            break;
        }
        default:
            FIXME("metafile type %ld not supported.\n", metafiledata->Type);
            return NotImplemented;
        }
        break;
    }
    default:
        FIXME("image type %d not supported.\n", data->Type);
        return NotImplemented;
    }

    return status;
}

static GpStatus metafile_deserialize_path(const BYTE *record_data, UINT data_size, GpPath **path)
{
    EmfPlusPath *data = (EmfPlusPath *)record_data;
    GpStatus status;
    BYTE *types;
    UINT size;
    DWORD i;

    *path = NULL;

    if (data_size <= FIELD_OFFSET(EmfPlusPath, data))
        return InvalidParameter;
    data_size -= FIELD_OFFSET(EmfPlusPath, data);

    if (data->PathPointFlags & 0x800) /* R */
    {
        FIXME("RLE encoded path data is not supported.\n");
        return NotImplemented;
    }
    else
    {
        if (data->PathPointFlags & 0x4000) /* C */
            size = sizeof(EmfPlusPoint);
        else
            size = sizeof(EmfPlusPointF);
        size += sizeof(BYTE); /* EmfPlusPathPointType */
        size *= data->PathPointCount;
    }

    if (data->PathPointCount > data_size || data_size < size)
        return InvalidParameter;

    status = GdipCreatePath(FillModeAlternate, path);
    if (status != Ok)
        return status;

    (*path)->pathdata.Count = data->PathPointCount;
    (*path)->pathdata.Points = malloc(data->PathPointCount * sizeof(*(*path)->pathdata.Points));
    (*path)->pathdata.Types = malloc(data->PathPointCount * sizeof(*(*path)->pathdata.Types));
    (*path)->datalen = (*path)->pathdata.Count;

    if (!(*path)->pathdata.Points || !(*path)->pathdata.Types)
    {
        GdipDeletePath(*path);
        return OutOfMemory;
    }

    if (data->PathPointFlags & 0x4000) /* C */
    {
        EmfPlusPoint *points = (EmfPlusPoint *)data->data;
        for (i = 0; i < data->PathPointCount; i++)
        {
            (*path)->pathdata.Points[i].X = points[i].X;
            (*path)->pathdata.Points[i].Y = points[i].Y;
        }
        types = (BYTE *)(points + i);
    }
    else
    {
        EmfPlusPointF *points = (EmfPlusPointF *)data->data;
        memcpy((*path)->pathdata.Points, points, sizeof(*points) * data->PathPointCount);
        types = (BYTE *)(points + data->PathPointCount);
    }

    memcpy((*path)->pathdata.Types, types, sizeof(*types) * data->PathPointCount);

    /* KernelEx-NG (build NEXT): as GdipCreatePath2 does it; the functions for paths take the points of a curve as given */
    (*path)->pathdata.Types[0] = PathPointTypeStart;
    for (i = 1; i < data->PathPointCount; i++)
    {
        BYTE type = types[i] & PathPointTypePathTypeMask;

        if (type == PathPointTypeStart || type == PathPointTypeLine)
            continue;
        if (type != PathPointTypeBezier || data->PathPointCount - i < 3 ||
                (types[i + 1] & PathPointTypePathTypeMask) != PathPointTypeBezier ||
                (types[i + 2] & PathPointTypePathTypeMask) != PathPointTypeBezier)
        {
            GdipDeletePath(*path);
            *path = NULL;
            return InvalidParameter;
        }
        i += 2;
    }

    return Ok;
}

/* KernelEx-NG (build NEXT): "node" gets its type when its contents are there, so that a region can always be deleted; a part that is
 * missing in the file is an error. */
static GpStatus metafile_read_region_node(struct memory_buffer *mbuf, GpRegion *region, region_element *node, UINT *count, UINT depth)
{
    const DWORD *type;
    GpStatus status;

    node->type = RegionDataEmptyRect;
    type = buffer_read(mbuf, sizeof(*type));
    if (!type || depth > MAX_REGION_DEPTH) return InvalidParameter;

    switch (*type)
    {
    case CombineModeReplace:
    case CombineModeIntersect:
    case CombineModeUnion:
    case CombineModeXor:
    case CombineModeExclude:
    case CombineModeComplement:
    {
        region_element *left, *right;

        left = calloc(1, sizeof(*left));
        if (!left)
            return OutOfMemory;

        right = calloc(1, sizeof(*right));
        if (!right)
        {
            free(left);
            return OutOfMemory;
        }

        status = metafile_read_region_node(mbuf, region, left, count, depth + 1);
        if (status == Ok)
        {
            status = metafile_read_region_node(mbuf, region, right, count, depth + 1);
            if (status == Ok)
            {
                node->type = *type;
                node->elementdata.combine.left = left;
                node->elementdata.combine.right = right;
                region->num_children += 2;
                return Ok;
            }
            delete_element(left);
        }

        free(left);
        free(right);
        return status;
    }
    case RegionDataRect:
    {
        const EmfPlusRectF *rect;

        rect = buffer_read(mbuf, sizeof(*rect));
        if (!rect)
            return InvalidParameter;

        node->type = RegionDataRect;
        memcpy(&node->elementdata.rect, rect, sizeof(*rect));
        *count += 1;
        return Ok;
    }
    case RegionDataPath:
    {
        const BYTE *path_data;
        const UINT *data_size;
        GpPath *path;

        data_size = buffer_read(mbuf, FIELD_OFFSET(EmfPlusRegionNodePath, RegionNodePath));
        if (!data_size)
            return InvalidParameter;

        path_data = buffer_read(mbuf, *data_size);
        if (!path_data)
            return InvalidParameter;

        *count += 1;
        if (*data_size >= FIELD_OFFSET(EmfPlusPath, data) && !((const EmfPlusPath *)path_data)->PathPointCount)
            return Ok;   /* a path without points: empty */
        status = metafile_deserialize_path(path_data, *data_size, &path);
        if (status == Ok)
        {
            node->type = RegionDataPath;
            node->elementdata.path = path;
        }
        return status;
    }
    case RegionDataEmptyRect:
    case RegionDataInfiniteRect:
        node->type = *type;
        *count += 1;
        return Ok;
    default:
        FIXME("element type %#lx is not supported\n", *type);
        break;
    }

    return InvalidParameter;
}

static GpStatus metafile_deserialize_region(const BYTE *record_data, UINT data_size, GpRegion **region)
{
    struct memory_buffer mbuf;
    GpStatus status;
    UINT count;

    *region = NULL;

    init_memory_buffer(&mbuf, record_data, data_size);

    if (!buffer_read(&mbuf, FIELD_OFFSET(EmfPlusRegion, RegionNode)))
        return InvalidParameter;

    status = GdipCreateRegion(region);
    if (status != Ok)
        return status;

    count = 0;
    status = metafile_read_region_node(&mbuf, *region, &(*region)->node, &count, 0);
    if (status == Ok && !count)
        status = InvalidParameter;

    if (status != Ok)
    {
        GdipDeleteRegion(*region);
        *region = NULL;
    }

    return status;
}

/* KernelEx-NG (build NEXT), from [MS-EMFPLUS] 2.2.2.29, EmfPlusPathGradientBrushData */
GpStatus WINGDIPAPI GdipSetPathGradientTransform(GpPathGradient *grad, GpMatrix *matrix);   /* not in the headers */
static GpStatus metafile_deserialize_path_gradient(const BYTE *record_data, UINT data_size, GpBrush **brush)
{
    const struct { DWORD Flags; INT WrapMode; ARGB CenterColor; EmfPlusPointF CenterPoint; } *data;
    const DWORD *count, *colors;
    const float *transform;
    struct memory_buffer mbuf;
    GpPathGradient *grad = NULL;
    GpPointF center;
    GpStatus status;
    GpPath *path;
    INT used;

    init_memory_buffer(&mbuf, record_data, data_size);

    if (!(data = buffer_read(&mbuf, sizeof(*data))) || !(count = buffer_read(&mbuf, sizeof(*count))) ||
            *count > mbuf.size / sizeof(ARGB) || !(colors = buffer_read(&mbuf, *count * sizeof(ARGB))))
        return InvalidParameter;
    used = *count;

    if (!(count = buffer_read(&mbuf, sizeof(*count))))
        return InvalidParameter;
    if (data->Flags & BrushDataPath)
    {
        const BYTE *path_data = buffer_read(&mbuf, *count);

        if (!path_data)
            return InvalidParameter;
        if ((status = metafile_deserialize_path(path_data, *count, &path)) != Ok)
            return status;
    }
    else
    {
        const GpPointF *points;

        if (*count > mbuf.size / sizeof(*points) || !(points = buffer_read(&mbuf, *count * sizeof(*points))))
            return InvalidParameter;
        if ((status = GdipCreatePath(FillModeAlternate, &path)) != Ok)
            return status;
        if ((status = GdipAddPathPolygon(path, points, *count)) != Ok)
        {
            GdipDeletePath(path);
            return status;
        }
    }
    status = GdipCreatePathGradientFromPath(path, &grad);
    GdipDeletePath(path);
    if (status != Ok)
        return status;

    center.X = data->CenterPoint.X;
    center.Y = data->CenterPoint.Y;
    GdipSetPathGradientWrapMode(grad, data->WrapMode);
    GdipSetPathGradientCenterColor(grad, data->CenterColor);
    GdipSetPathGradientCenterPoint(grad, &center);
    if (used)
        GdipSetPathGradientSurroundColorsWithCount(grad, (const ARGB *)colors, &used);

    status = InvalidParameter;
    if (data->Flags & BrushDataTransform)
    {
        if (!(transform = buffer_read(&mbuf, 6 * sizeof(float))))
            goto done;
        GdipSetPathGradientTransform(grad, (GpMatrix *)transform);
    }
    if (data->Flags & (BrushDataPresetColors | BrushDataBlendFactorsH))
    {
        const REAL *positions;
        const DWORD *values;

        if (!(count = buffer_read(&mbuf, sizeof(*count))) || *count > mbuf.size / (sizeof(REAL) + sizeof(DWORD)) ||
                !(positions = buffer_read(&mbuf, *count * sizeof(REAL))) ||
                !(values = buffer_read(&mbuf, *count * sizeof(DWORD))))
            goto done;
        if (data->Flags & BrushDataPresetColors)
            GdipSetPathGradientPresetBlend(grad, (const ARGB *)values, positions, *count);
        else
            GdipSetPathGradientBlend(grad, (const REAL *)values, positions, *count);
    }
    if (data->Flags & BrushDataFocusScales)
    {
        const REAL *scales;

        if (!(count = buffer_read(&mbuf, sizeof(*count))) || !(scales = buffer_read(&mbuf, 2 * sizeof(REAL))))
            goto done;
        GdipSetPathGradientFocusScales(grad, scales[0], scales[1]);
    }
    if (data->Flags & BrushDataIsGammaCorrected)
        GdipSetPathGradientGammaCorrection(grad, TRUE);
    status = Ok;

done:
    if (status == Ok)
        *brush = (GpBrush *)grad;
    else
        GdipDeleteBrush((GpBrush *)grad);
    return status;
}

/* KernelEx-NG (build NEXT), from [MS-EMFPLUS] 2.2.1.9 and 2.2.2.44 */
static GpStatus metafile_deserialize_string_format(const BYTE *record_data, UINT data_size, GpStringFormat **format)
{
    const struct
    {
        DWORD Version, Flags, Language, Align, LineAlign, DigitSubstitution, DigitLanguage;
        REAL FirstTab;
        INT Hotkey;
        REAL Leading, Trailing, Tracking;
        DWORD Trimming;
        INT Tabs, Ranges;
    } *data;
    struct memory_buffer mbuf;
    const void *tabs = NULL, *ranges = NULL;
    GpStatus status;

    init_memory_buffer(&mbuf, record_data, data_size);
    if (!(data = buffer_read(&mbuf, sizeof(*data))) || data->Tabs < 0 || data->Ranges < 0 ||
            (UINT)data->Tabs > mbuf.size / sizeof(REAL) || (UINT)data->Ranges > mbuf.size / sizeof(CharacterRange))
        return InvalidParameter;
    if (data->Tabs && !(tabs = buffer_read(&mbuf, data->Tabs * sizeof(REAL))))
        return InvalidParameter;
    if (data->Ranges && !(ranges = buffer_read(&mbuf, data->Ranges * sizeof(CharacterRange))))
        return InvalidParameter;

    status = GdipCreateStringFormat(data->Flags, LOWORD(data->Language), format);
    if (status != Ok)
        return status;
    GdipSetStringFormatAlign(*format, data->Align);
    GdipSetStringFormatLineAlign(*format, data->LineAlign);
    GdipSetStringFormatHotkeyPrefix(*format, data->Hotkey);
    GdipSetStringFormatTrimming(*format, data->Trimming);
    GdipSetStringFormatDigitSubstitution(*format, LOWORD(data->DigitLanguage), data->DigitSubstitution);
    if (tabs)
        GdipSetStringFormatTabStops(*format, data->FirstTab, data->Tabs, tabs);
    if (ranges)
        GdipSetStringFormatMeasurableCharacterRanges(*format, data->Ranges, ranges);
    return Ok;
}

static GpStatus metafile_deserialize_brush(const BYTE *record_data, UINT data_size, GpBrush **brush)
{
    static const UINT header_size = FIELD_OFFSET(EmfPlusBrush, BrushData);
    EmfPlusBrush *data = (EmfPlusBrush *)record_data;
    EmfPlusTransformMatrix *transform = NULL;
    DWORD brushflags;
    GpStatus status;
    UINT offset;

    *brush = NULL;

    if (data_size < header_size)
        return InvalidParameter;

    switch (data->Type)
    {
    case BrushTypeSolidColor:
        if (data_size != header_size + sizeof(EmfPlusSolidBrushData))
            return InvalidParameter;

        status = GdipCreateSolidFill(data->BrushData.solid.SolidColor, (GpSolidFill **)brush);
        break;
    case BrushTypeHatchFill:
        if (data_size != header_size + sizeof(EmfPlusHatchBrushData))
            return InvalidParameter;

        status = GdipCreateHatchBrush(data->BrushData.hatch.HatchStyle, data->BrushData.hatch.ForeColor,
            data->BrushData.hatch.BackColor, (GpHatch **)brush);
        break;
    case BrushTypeTextureFill:
    {
        GpImage *image;

        offset = header_size + FIELD_OFFSET(EmfPlusTextureBrushData, OptionalData);
        if (data_size <= offset)
            return InvalidParameter;

        brushflags = data->BrushData.texture.BrushDataFlags;
        if (brushflags & BrushDataTransform)
        {
            if (data_size <= offset + sizeof(EmfPlusTransformMatrix))
                return InvalidParameter;
            transform = (EmfPlusTransformMatrix *)(record_data + offset);
            offset += sizeof(EmfPlusTransformMatrix);
        }

        status = metafile_deserialize_image(record_data + offset, data_size - offset, &image);
        if (status != Ok)
            return status;

        status = GdipCreateTexture(image, data->BrushData.texture.WrapMode, (GpTexture **)brush);
        if (status == Ok && transform && !(brushflags & BrushDataDoNotTransform))
            GdipSetTextureTransform((GpTexture *)*brush, (const GpMatrix *)transform);

        GdipDisposeImage(image);
        break;
    }
    case BrushTypeLinearGradient:
    {
        GpLineGradient *gradient = NULL;
        GpRectF rect;
        UINT position_count = 0;

        offset = header_size + FIELD_OFFSET(EmfPlusLinearGradientBrushData, OptionalData);
        if (data_size < offset)
            return InvalidParameter;

        brushflags = data->BrushData.lineargradient.BrushDataFlags;
        if ((brushflags & BrushDataPresetColors) && (brushflags & (BrushDataBlendFactorsH | BrushDataBlendFactorsV)))
            return InvalidParameter;

        if (brushflags & BrushDataTransform)
        {
            if (data_size < offset + sizeof(EmfPlusTransformMatrix))
                return InvalidParameter;
            transform = (EmfPlusTransformMatrix *)(record_data + offset);
            offset += sizeof(EmfPlusTransformMatrix);
        }

        if (brushflags & (BrushDataPresetColors | BrushDataBlendFactorsH | BrushDataBlendFactorsV))
        {
            if (data_size <= offset + sizeof(DWORD)) /* Number of factors/preset colors. */
                return InvalidParameter;
            position_count = *(DWORD *)(record_data + offset);
            offset += sizeof(DWORD);
            if (position_count > data_size / sizeof(float))
                return InvalidParameter;
        }

        if (brushflags & BrushDataPresetColors)
        {
            if (data_size != offset + position_count * (sizeof(float) + sizeof(EmfPlusARGB)))
                return InvalidParameter;
        }
        else if (brushflags & BrushDataBlendFactorsH)
        {
            if (data_size != offset + position_count * 2 * sizeof(float))
                return InvalidParameter;
        }

        rect.X = data->BrushData.lineargradient.RectF.X;
        rect.Y = data->BrushData.lineargradient.RectF.Y;
        rect.Width = data->BrushData.lineargradient.RectF.Width;
        rect.Height = data->BrushData.lineargradient.RectF.Height;

        status = GdipCreateLineBrushFromRect(&rect, data->BrushData.lineargradient.StartColor,
            data->BrushData.lineargradient.EndColor, LinearGradientModeHorizontal,
            data->BrushData.lineargradient.WrapMode, &gradient);
        if (status == Ok)
        {
            if (transform)
                status = GdipSetLineTransform(gradient, (const GpMatrix *)transform);

            if (status == Ok)
            {
                if (brushflags & BrushDataPresetColors)
                    status = GdipSetLinePresetBlend(gradient, (ARGB *)(record_data + offset +
                        position_count * sizeof(REAL)), (REAL *)(record_data + offset), position_count);
                else if (brushflags & BrushDataBlendFactorsH)
                    status = GdipSetLineBlend(gradient, (REAL *)(record_data + offset + position_count * sizeof(REAL)),
                        (REAL *)(record_data + offset), position_count);

                if (brushflags & BrushDataIsGammaCorrected)
                    FIXME("BrushDataIsGammaCorrected is not handled.\n");
            }
        }

        if (status == Ok)
            *brush = (GpBrush *)gradient;
        else
            GdipDeleteBrush((GpBrush *)gradient);

        break;
    }
    case BrushTypePathGradient:   /* KernelEx-NG (build NEXT) */
        status = metafile_deserialize_path_gradient(record_data + header_size, data_size - header_size, brush);
        break;
    default:
        FIXME("brush type %lu is not supported.\n", data->Type);
        return NotImplemented;
    }

    return status;
}

static GpStatus metafile_deserialize_custom_line_cap(const BYTE *record_data, UINT data_size, GpCustomLineCap **cap)
{
    EmfPlusCustomStartCapData *custom_cap_data = (EmfPlusCustomStartCapData *)record_data;
    EmfPlusCustomLineCap *line_cap;
    GpStatus status;
    UINT offset;

    *cap = NULL;

    if (data_size < FIELD_OFFSET(EmfPlusCustomStartCapData, data))
        return InvalidParameter;
    if (data_size < FIELD_OFFSET(EmfPlusCustomStartCapData, data) + custom_cap_data->CustomStartCapSize)
        return InvalidParameter;
    offset = FIELD_OFFSET(EmfPlusCustomStartCapData, data);
    line_cap = (EmfPlusCustomLineCap *)(record_data + offset);

    if (data_size < offset + FIELD_OFFSET(EmfPlusCustomLineCap, CustomLineCapData))
        return InvalidParameter;
    offset += FIELD_OFFSET(EmfPlusCustomLineCap, CustomLineCapData);

    if (line_cap->Type == CustomLineCapTypeAdjustableArrow)
    {
        EmfPlusCustomLineCapArrowData *arrow_data;
        GpAdjustableArrowCap *arrow_cap;

        arrow_data = (EmfPlusCustomLineCapArrowData *)(record_data + offset);

        if (data_size < offset + sizeof(EmfPlusCustomLineCapArrowData))
            return InvalidParameter;

        if ((status = GdipCreateAdjustableArrowCap(arrow_data->Height, arrow_data->Width,
                                                   arrow_data->FillState, &arrow_cap)))
            return status;

        if ((status = GdipSetAdjustableArrowCapMiddleInset(arrow_cap, arrow_data->MiddleInset)))
            goto arrow_cap_failed;
        if ((status = GdipSetCustomLineCapStrokeCaps((GpCustomLineCap *)arrow_cap, arrow_data->LineStartCap, arrow_data->LineEndCap)))
            goto arrow_cap_failed;
        if ((status = GdipSetCustomLineCapStrokeJoin((GpCustomLineCap *)arrow_cap, arrow_data->LineJoin)))
            goto arrow_cap_failed;
        if ((status = GdipSetCustomLineCapWidthScale((GpCustomLineCap *)arrow_cap, arrow_data->WidthScale)))
            goto arrow_cap_failed;

        *cap = (GpCustomLineCap *)arrow_cap;
        return Ok;

    arrow_cap_failed:
        GdipDeleteCustomLineCap((GpCustomLineCap *)arrow_cap);
        return status;
    }
    else
    {
        GpPath *path, *fill_path = NULL, *stroke_path = NULL;
        EmfPlusCustomLineCapData *line_cap_data;
        GpCustomLineCap *line_cap = NULL;
        GpStatus status;

        line_cap_data = (EmfPlusCustomLineCapData *)(record_data + offset);

        if (data_size < offset + FIELD_OFFSET(EmfPlusCustomLineCapData, OptionalData))
            return InvalidParameter;
        offset += FIELD_OFFSET(EmfPlusCustomLineCapData, OptionalData);

        if (line_cap_data->CustomLineCapDataFlags == CustomLineCapDataFillPath)
        {
            EmfPlusCustomLineCapDataFillPath *fill_path = (EmfPlusCustomLineCapDataFillPath *)(record_data + offset);

            if (data_size < offset + FIELD_OFFSET(EmfPlusCustomLineCapDataFillPath, FillPath))
                return InvalidParameter;
            if (data_size < offset + fill_path->FillPathLength)
                return InvalidParameter;

            offset += FIELD_OFFSET(EmfPlusCustomLineCapDataFillPath, FillPath);
        }
        else
        {
            EmfPlusCustomLineCapDataLinePath *line_path = (EmfPlusCustomLineCapDataLinePath *)(record_data + offset);

            if (data_size < offset + FIELD_OFFSET(EmfPlusCustomLineCapDataLinePath, LinePath))
                return InvalidParameter;
            if (data_size < offset + line_path->LinePathLength)
                return InvalidParameter;

            offset += FIELD_OFFSET(EmfPlusCustomLineCapDataLinePath, LinePath);
        }

        if ((status = metafile_deserialize_path(record_data + offset, data_size - offset, &path)))
            return status;

        if (line_cap_data->CustomLineCapDataFlags == CustomLineCapDataFillPath)
            fill_path = path;
        else
            stroke_path = path;

        if ((status = GdipCreateCustomLineCap(fill_path, stroke_path, line_cap_data->BaseCap,
                                              line_cap_data->BaseInset, &line_cap)))
            goto default_cap_failed;
        if ((status = GdipSetCustomLineCapStrokeCaps(line_cap, line_cap_data->StrokeStartCap, line_cap_data->StrokeEndCap)))
            goto default_cap_failed;
        if ((status = GdipSetCustomLineCapStrokeJoin(line_cap, line_cap_data->StrokeJoin)))
            goto default_cap_failed;
        if ((status = GdipSetCustomLineCapWidthScale(line_cap, line_cap_data->WidthScale)))
            goto default_cap_failed;

        GdipDeletePath(path);
        *cap = line_cap;
        return Ok;

    default_cap_failed:
        if (line_cap)
            GdipDeleteCustomLineCap(line_cap);
        GdipDeletePath(path);
        return status;
    }
}

static GpStatus metafile_get_pen_brush_data_offset(EmfPlusPen *data, UINT data_size, DWORD *ret)
{
    EmfPlusPenData *pendata = (EmfPlusPenData *)data->data;
    DWORD offset = FIELD_OFFSET(EmfPlusPen, data);

    if (data_size <= offset)
        return InvalidParameter;

    offset += FIELD_OFFSET(EmfPlusPenData, OptionalData);
    if (data_size <= offset)
        return InvalidParameter;

    if (pendata->PenDataFlags & PenDataTransform)
        offset += sizeof(EmfPlusTransformMatrix);

    if (pendata->PenDataFlags & PenDataStartCap)
        offset += sizeof(DWORD);

    if (pendata->PenDataFlags & PenDataEndCap)
        offset += sizeof(DWORD);

    if (pendata->PenDataFlags & PenDataJoin)
        offset += sizeof(DWORD);

    if (pendata->PenDataFlags & PenDataMiterLimit)
        offset += sizeof(REAL);

    if (pendata->PenDataFlags & PenDataLineStyle)
        offset += sizeof(DWORD);

    if (pendata->PenDataFlags & PenDataDashedLineCap)
        offset += sizeof(DWORD);

    if (pendata->PenDataFlags & PenDataDashedLineOffset)
        offset += sizeof(REAL);

    if (pendata->PenDataFlags & PenDataDashedLine)
    {
        EmfPlusDashedLineData *dashedline = (EmfPlusDashedLineData *)((BYTE *)data + offset);

        offset += FIELD_OFFSET(EmfPlusDashedLineData, data);
        if (data_size <= offset || dashedline->DashedLineDataSize > data_size / sizeof(float))
            return InvalidParameter;

        offset += dashedline->DashedLineDataSize * sizeof(float);
    }

    if (pendata->PenDataFlags & PenDataNonCenter)
        offset += sizeof(DWORD);

    if (pendata->PenDataFlags & PenDataCompoundLine)
    {
        EmfPlusCompoundLineData *compoundline = (EmfPlusCompoundLineData *)((BYTE *)data + offset);

        offset += FIELD_OFFSET(EmfPlusCompoundLineData, data);
        if (data_size <= offset)
            return InvalidParameter;

        /* KernelEx-NG (build NEXT): sizes above the record's own made the offset wrap around */
        if (compoundline->CompoundLineDataSize > data_size / sizeof(float))
            return InvalidParameter;
        offset += compoundline->CompoundLineDataSize * sizeof(float);
    }

    if (pendata->PenDataFlags & PenDataCustomStartCap)
    {
        EmfPlusCustomStartCapData *startcap = (EmfPlusCustomStartCapData *)((BYTE *)data + offset);

        offset += FIELD_OFFSET(EmfPlusCustomStartCapData, data);
        if (data_size <= offset)
            return InvalidParameter;

        if (startcap->CustomStartCapSize > data_size)
            return InvalidParameter;
        offset += startcap->CustomStartCapSize;
    }

    if (pendata->PenDataFlags & PenDataCustomEndCap)
    {
        EmfPlusCustomEndCapData *endcap = (EmfPlusCustomEndCapData *)((BYTE *)data + offset);

        offset += FIELD_OFFSET(EmfPlusCustomEndCapData, data);
        if (data_size <= offset)
            return InvalidParameter;

        if (endcap->CustomEndCapSize > data_size)
            return InvalidParameter;
        offset += endcap->CustomEndCapSize;
    }

    if (offset >= data_size)
        return InvalidParameter;

    *ret = offset;
    return Ok;
}

/* KernelEx-NG (build NEXT) */
static void play_note_brush(GpMetafile *metafile, const GpBrush *brush)
{
    if (brush->bt != BrushTypeSolidColor || ((const GpSolidFill *)brush)->color >> 24 != 0xff)
        metafile->beyond_gdi = TRUE;
}

static GpStatus play_solid_fill(GpMetafile *metafile, ARGB color, GpSolidFill **fill)
{
    if (color >> 24 != 0xff)
        metafile->beyond_gdi = TRUE;
    return GdipCreateSolidFill(color, fill);
}

static GpStatus METAFILE_PlaybackObject(GpMetafile *metafile, UINT flags, UINT data_size, const BYTE *record_data)
{
    BYTE type = (flags >> 8) & 0x7f;
    BYTE id = flags & 0xff;
    void *object = NULL;
    GpStatus status;

    if (type > ObjectTypeMax || id >= EmfPlusObjectTableSize)
        return InvalidParameter;

    /* KernelEx-NG (build NEXT): objects of more than about 64 KB come in several records, each with the total size first */
    if (flags & 0x8000)
    {
        DWORD total;
        BYTE *buffer;

        if (data_size <= sizeof(DWORD))
            return InvalidParameter;
        total = *(DWORD *)record_data;
        data_size -= sizeof(DWORD);
        if (!total)
            return InvalidParameter;   /* realloc() to nothing would free the block */
        if (metafile->partial_flags != flags || metafile->partial_total != total)
        {
            metafile->partial_flags = flags;
            metafile->partial_total = total;
            metafile->partial_size = 0;
        }
        /* grown with the data that is there, not to what a damaged file claims */
        data_size = min(data_size, total - metafile->partial_size);
        buffer = realloc(metafile->partial_object, metafile->partial_size + data_size);
        if (!buffer)
            return OutOfMemory;
        metafile->partial_object = buffer;
        memcpy(buffer + metafile->partial_size, record_data + sizeof(DWORD), data_size);
        metafile->partial_size += data_size;
        if (metafile->partial_size < total)
            return Ok;

        record_data = metafile->partial_object;
        metafile->partial_object = NULL;
        metafile->partial_flags = metafile->partial_size = 0;
        status = METAFILE_PlaybackObject(metafile, flags & 0x7fff, total, record_data);
        free((BYTE *)record_data);
        return status;
    }

    switch (type)
    {
    case ObjectTypeBrush:
        status = metafile_deserialize_brush(record_data, data_size, (GpBrush **)&object);
        if (status == Ok)
            play_note_brush(metafile, object);
        break;
    case ObjectTypePen:
    {
        EmfPlusPen *data = (EmfPlusPen *)record_data;
        EmfPlusPenData *pendata = (EmfPlusPenData *)data->data;
        GpCustomLineCap *custom_line_cap;
        GpBrush *brush;
        DWORD offset;
        GpPen *pen;

        status = metafile_get_pen_brush_data_offset(data, data_size, &offset);
        if (status != Ok)
            return status;

        status = metafile_deserialize_brush(record_data + offset, data_size - offset, &brush);
        if (status != Ok)
            return status;
        play_note_brush(metafile, brush);

        status = GdipCreatePen2(brush, pendata->PenWidth, pendata->PenUnit, &pen);
        GdipDeleteBrush(brush);
        if (status != Ok)
            return status;

        offset = FIELD_OFFSET(EmfPlusPenData, OptionalData);

        if (pendata->PenDataFlags & PenDataTransform)
        {
            /* KernelEx-NG (build NEXT); a matrix that cannot be inverted is refused and the pen stays as it is */
            GdipSetPenTransform(pen, (GpMatrix *)((BYTE *)pendata + offset));
            offset += sizeof(EmfPlusTransformMatrix);
        }

        if (pendata->PenDataFlags & PenDataStartCap)
        {
            if ((status = GdipSetPenStartCap(pen, *(DWORD *)((BYTE *)pendata + offset))) != Ok)
                goto penfailed;
            offset += sizeof(DWORD);
        }

        if (pendata->PenDataFlags & PenDataEndCap)
        {
            if ((status = GdipSetPenEndCap(pen, *(DWORD *)((BYTE *)pendata + offset))) != Ok)
                goto penfailed;
            offset += sizeof(DWORD);
        }

        if (pendata->PenDataFlags & PenDataJoin)
        {
            if ((status = GdipSetPenLineJoin(pen, *(DWORD *)((BYTE *)pendata + offset))) != Ok)
                goto penfailed;
            offset += sizeof(DWORD);
        }

        if (pendata->PenDataFlags & PenDataMiterLimit)
        {
            if ((status = GdipSetPenMiterLimit(pen, *(REAL *)((BYTE *)pendata + offset))) != Ok)
                goto penfailed;
            offset += sizeof(REAL);
        }

        if (pendata->PenDataFlags & PenDataLineStyle)
        {
            if ((status = GdipSetPenDashStyle(pen, *(DWORD *)((BYTE *)pendata + offset))) != Ok)
                goto penfailed;
            offset += sizeof(DWORD);
        }

        if (pendata->PenDataFlags & PenDataDashedLineCap)
        {
            GdipSetPenDashCap197819(pen, *(DWORD *)((BYTE *)pendata + offset));   /* KernelEx-NG (build NEXT) */
            offset += sizeof(DWORD);
        }

        if (pendata->PenDataFlags & PenDataDashedLineOffset)
        {
            if ((status = GdipSetPenDashOffset(pen, *(REAL *)((BYTE *)pendata + offset))) != Ok)
                goto penfailed;
            offset += sizeof(REAL);
        }

        if (pendata->PenDataFlags & PenDataDashedLine)
        {
            EmfPlusDashedLineData *dashedline = (EmfPlusDashedLineData *)((BYTE *)pendata + offset);
            /* KernelEx-NG (build NEXT): it was left out, so the pen was "custom" without a pattern. Its size was checked by
             * metafile_get_pen_brush_data_offset(). */
            if (dashedline->DashedLineDataSize &&
                (status = GdipSetPenDashArray(pen, (REAL *)dashedline->data, dashedline->DashedLineDataSize)) != Ok)
                goto penfailed;
            offset += FIELD_OFFSET(EmfPlusDashedLineData, data) + dashedline->DashedLineDataSize * sizeof(float);
        }

        if (pendata->PenDataFlags & PenDataNonCenter)
        {
            GdipSetPenMode(pen, *(DWORD *)((BYTE *)pendata + offset));   /* KernelEx-NG (build NEXT) */
            offset += sizeof(DWORD);
        }

        if (pendata->PenDataFlags & PenDataCompoundLine)
        {
            EmfPlusCompoundLineData *compoundline = (EmfPlusCompoundLineData *)((BYTE *)pendata + offset);
            GdipSetPenCompoundArray(pen, (REAL *)compoundline->data, compoundline->CompoundLineDataSize);   /* KernelEx-NG (build NEXT) */
            offset += FIELD_OFFSET(EmfPlusCompoundLineData, data) + compoundline->CompoundLineDataSize * sizeof(float);
        }

        if (pendata->PenDataFlags & PenDataCustomStartCap)
        {
            EmfPlusCustomStartCapData *startcap = (EmfPlusCustomStartCapData *)((BYTE *)pendata + offset);
            if ((status = metafile_deserialize_custom_line_cap((BYTE *)startcap,
                    data_size - ((BYTE *)startcap - record_data), &custom_line_cap)) != Ok)
                goto penfailed;
            status = GdipSetPenCustomStartCap(pen, custom_line_cap);
            GdipDeleteCustomLineCap(custom_line_cap);
            if (status != Ok)
                goto penfailed;
            offset += FIELD_OFFSET(EmfPlusCustomStartCapData, data) + startcap->CustomStartCapSize;
        }

        if (pendata->PenDataFlags & PenDataCustomEndCap)
        {
            EmfPlusCustomEndCapData *endcap = (EmfPlusCustomEndCapData *)((BYTE *)pendata + offset);
            if ((status = metafile_deserialize_custom_line_cap((BYTE *)endcap,
                    data_size - ((BYTE *)endcap - record_data), &custom_line_cap)) != Ok)
                goto penfailed;
            status = GdipSetPenCustomEndCap(pen, custom_line_cap);
            GdipDeleteCustomLineCap(custom_line_cap);
            if (status != Ok)
                goto penfailed;
            offset += FIELD_OFFSET(EmfPlusCustomEndCapData, data) + endcap->CustomEndCapSize;
        }

        object = pen;
        break;

    penfailed:
        GdipDeletePen(pen);
        return status;
    }
    case ObjectTypePath:
        status = metafile_deserialize_path(record_data, data_size, (GpPath **)&object);
        break;
    case ObjectTypeRegion:
        status = metafile_deserialize_region(record_data, data_size, (GpRegion **)&object);
        break;
    case ObjectTypeImage:
        status = metafile_deserialize_image(record_data, data_size, (GpImage **)&object);
        metafile->beyond_gdi = TRUE;
        break;
    case ObjectTypeFont:
    {
        EmfPlusFont *data = (EmfPlusFont *)record_data;
        GpFontFamily *family;
        WCHAR *familyname;

        if (data_size <= FIELD_OFFSET(EmfPlusFont, FamilyName))
            return InvalidParameter;
        data_size -= FIELD_OFFSET(EmfPlusFont, FamilyName);

        if (data_size < data->Length * sizeof(WCHAR))
            return InvalidParameter;

        if (!(familyname = malloc((data->Length + 1) * sizeof(*familyname))))
            return OutOfMemory;

        memcpy(familyname, data->FamilyName, data->Length * sizeof(*familyname));
        familyname[data->Length] = 0;

        status = GdipCreateFontFamilyFromName(familyname, NULL, &family);
        free(familyname);

        /* If a font family cannot be created from family name, native
           falls back to a sans serif font. */
        if (status != Ok)
            status = GdipGetGenericFontFamilySansSerif(&family);
        if (status != Ok)
            return status;

        status = GdipCreateFont(family, data->EmSize, data->FontStyleFlags, data->SizeUnit, (GpFont **)&object);
        GdipDeleteFontFamily(family);
        break;
    }
    case ObjectTypeImageAttributes:
    {
        EmfPlusImageAttributes *data = (EmfPlusImageAttributes *)record_data;
        GpImageAttributes *attributes = NULL;

        if (data_size != sizeof(*data))
            return InvalidParameter;

        if ((status = GdipCreateImageAttributes(&attributes)) != Ok)
            return status;

        status = GdipSetImageAttributesWrapMode(attributes, data->WrapMode, *(DWORD *)&data->ClampColor,
                !!data->ObjectClamp);
        if (status == Ok)
            object = attributes;
        else
            GdipDisposeImageAttributes(attributes);
        break;
    }
    case ObjectTypeStringFormat:   /* KernelEx-NG (build NEXT) */
        status = metafile_deserialize_string_format(record_data, data_size, (GpStringFormat **)&object);
        break;
    default:
        FIXME("not implemented for object type %d.\n", type);
        return NotImplemented;
    }

    if (status == Ok)
        metafile_set_object_table_entry(metafile, id, type, object);

    return status;
}

/* KernelEx-NG (build NEXT): Microsoft's GDI+ writes 0xffffffff for "no attributes" */
static GpStatus metafile_get_image_attributes(GpMetafile *metafile, DWORD id, GpImageAttributes **attributes)
{
    *attributes = NULL;
    if (id == ~0u)
        return Ok;
    if (id >= EmfPlusObjectTableSize || metafile->objtable[id].type != ObjectTypeImageAttributes)
        return InvalidParameter;
    *attributes = metafile->objtable[id].u.image_attributes;
    return Ok;
}

/* KernelEx-NG (build NEXT): the brush of a record: a color (flag S) or an object. "solid" is to be deleted. */
static GpStatus metafile_get_brush(GpMetafile *metafile, UINT flags, DWORD id, GpSolidFill **solid, GpBrush **brush)
{
    GpStatus status;

    *solid = NULL;
    if (flags & 0x8000)
    {
        status = play_solid_fill(metafile, id, solid);
        *brush = (GpBrush *)*solid;
        return status;
    }
    if (id >= EmfPlusObjectTableSize || metafile->objtable[id].type != ObjectTypeBrush)
        return InvalidParameter;
    *brush = metafile->objtable[id].u.brush;
    return Ok;
}

/* KernelEx-NG (build NEXT): the points of a record, as [MS-EMFPLUS] 2.3.4 describes: relative to the point before (flag P,
 * 2.2.2.21/22: 7 bits in a byte, or 15 bits in two with the highest bit set), as 16-bit integers (flag C) or as floats. */
static BOOL metafile_read_relative(const BYTE **data, UINT *size, REAL *value)
{
    if (!*size)
        return FALSE;
    if (**data & 0x80)
    {
        if (*size < 2)
            return FALSE;
        *value += (SHORT)(((*data)[0] << 9) | ((*data)[1] << 1)) / 2;
        *data += 2;
        *size -= 2;
    }
    else
    {
        *value += (signed char)(**data << 1) / 2;
        *data += 1;
        *size -= 1;
    }
    return TRUE;
}

static GpStatus metafile_read_points(UINT flags, DWORD count, const BYTE *data, UINT size, GpPointF **points)
{
    REAL x = 0.0, y = 0.0;
    DWORD i;

    *points = NULL;
    if (!count || count > size / ((flags & 0x800) ? 2 : (flags & 0x4000) ? sizeof(EmfPlusPoint) : sizeof(EmfPlusPointF)))
        return InvalidParameter;
    if (!(*points = malloc(count * sizeof(**points))))
        return OutOfMemory;

    for (i = 0; i < count; i++)
    {
        if (flags & 0x800)
        {
            if (!metafile_read_relative(&data, &size, &x) || !metafile_read_relative(&data, &size, &y))
            {
                free(*points);
                *points = NULL;
                return InvalidParameter;
            }
            (*points)[i].X = x;
            (*points)[i].Y = y;
        }
        else if (flags & 0x4000)
        {
            (*points)[i].X = ((const EmfPlusPoint *)data)[i].X;
            (*points)[i].Y = ((const EmfPlusPoint *)data)[i].Y;
        }
        else
        {
            (*points)[i].X = ((const EmfPlusPointF *)data)[i].X;
            (*points)[i].Y = ((const EmfPlusPointF *)data)[i].Y;
        }
    }
    return Ok;
}

/* KernelEx-NG (build NEXT): the records for lines, curves and polygons, which Wine's gdiplus does not write (it makes paths of
 * them) and did not play: Microsoft's GDI+ writes them, so most of its pictures were missing. */
static GpStatus metafile_play_points(GpMetafile *metafile, EmfPlusRecordType type, UINT flags, UINT size, const BYTE *data)
{
    GpGraphics *graphics = metafile->playback_graphics;
    UINT header = type == EmfPlusRecordTypeDrawCurve ? 16 : (type == EmfPlusRecordTypeDrawLines ||
        type == EmfPlusRecordTypeDrawBeziers) ? 4 : 8, id = flags & 0xff;
    const DWORD *fields = (const DWORD *)data;
    GpSolidFill *solid = NULL;
    GpBrush *brush = NULL;
    GpPen *pen = NULL;
    GpPointF *points;
    GpStatus status;

    if (size <= header)
        return InvalidParameter;
    if (type == EmfPlusRecordTypeFillPolygon)
    {
        if ((status = metafile_get_brush(metafile, flags, fields[0], &solid, &brush)) != Ok)
            return status;
    }
    else
    {
        if (id >= EmfPlusObjectTableSize || metafile->objtable[id].type != ObjectTypePen)
            return InvalidParameter;
        pen = metafile->objtable[id].u.pen;
    }

    status = metafile_read_points(flags, fields[header / 4 - 1], data + header, size - header, &points);
    if (status == Ok)
    {
        DWORD count = fields[header / 4 - 1];

        switch (type)
        {
        case EmfPlusRecordTypeDrawLines:
            status = (flags & 0x2000) ? GdipDrawPolygon(graphics, pen, points, count) : GdipDrawLines(graphics, pen, points, count);
            break;
        case EmfPlusRecordTypeDrawBeziers:
            status = GdipDrawBeziers(graphics, pen, points, count);
            break;
        case EmfPlusRecordTypeDrawClosedCurve:
            status = GdipDrawClosedCurve2(graphics, pen, points, count, *(const REAL *)data);
            break;
        case EmfPlusRecordTypeDrawCurve:   /* tension, offset, number of segments, count */
            status = GdipDrawCurve3(graphics, pen, points, count, fields[1], fields[2], *(const REAL *)data);
            break;
        default:
            status = GdipFillPolygon(graphics, brush, points, count, (flags & 0x2000) ? FillModeWinding : FillModeAlternate);
            break;
        }
        free(points);
    }
    GdipDeleteBrush((GpBrush *)solid);
    return status;
}

/* KernelEx-NG (build NEXT) */
static GpStatus metafile_play_string(GpMetafile *metafile, UINT flags, UINT size, const BYTE *data)
{
    const struct { DWORD Brush, Format, Length; GpRectF Rect; WCHAR Text[1]; } *draw = (const void *)data;
    static const UINT header = 28;
    GpStringFormat *format = NULL;
    BYTE font = flags & 0xff;
    GpSolidFill *solid;
    GpBrush *brush;
    GpStatus status;

    if (size < header || draw->Length > (size - header) / sizeof(WCHAR) || font >= EmfPlusObjectTableSize ||
            metafile->objtable[font].type != ObjectTypeFont)
        return InvalidParameter;
    if (draw->Format < EmfPlusObjectTableSize && metafile->objtable[draw->Format].type == ObjectTypeStringFormat)
        format = metafile->objtable[draw->Format].u.string_format;
    if ((status = metafile_get_brush(metafile, flags, draw->Brush, &solid, &brush)) != Ok)
        return status;
    status = GdipDrawString(metafile->playback_graphics, draw->Text, draw->Length, metafile->objtable[font].u.font,
        &draw->Rect, format, brush);
    GdipDeleteBrush((GpBrush *)solid);
    return status;
}

static GpStatus metafile_set_clip_region(GpMetafile *metafile, GpRegion *region, CombineMode mode)
{
    GpMatrix world_to_device;

    get_graphics_transform(metafile->playback_graphics, CoordinateSpaceDevice, CoordinateSpaceWorld, &world_to_device);

    GdipTransformRegion(region, &world_to_device);
    GdipCombineRegionRegion(metafile->clip, region, mode);

    return METAFILE_PlaybackUpdateClip(metafile);
}

GpStatus WINGDIPAPI GdipPlayMetafileRecord(GDIPCONST GpMetafile *metafile,
    EmfPlusRecordType recordType, UINT flags, UINT dataSize, GDIPCONST BYTE *data)
{
    GpStatus stat;
    GpMetafile *real_metafile = (GpMetafile*)metafile;

    TRACE("(%p,%x,%x,%d,%p)\n", metafile, recordType, flags, dataSize, data);

    if (!metafile || (dataSize && !data) || dataSize > 0x7ffffff0 || !metafile->playback_graphics)
        return InvalidParameter;

    if (recordType >= 1 && recordType <= 0x7a)
    {
        /* regular EMF record */
        if (metafile->playback_dc)
        {
            ENHMETARECORD *record;

            /* KernelEx-NG (build NEXT): a record restores what a record saved, not a level of EnumEnhMetaFile or the program */
            if (recordType == EMR_RESTOREDC)
            {
                int level = dataSize >= sizeof(int) ? *(const int *)data : 0;

                if (level >= 0 || level < -real_metafile->saved_levels)
                    return Ok;
                real_metafile->saved_levels += level;
            }

            record = calloc(1, dataSize + 8);

            if (record)
            {
                record->iType = recordType;
                record->nSize = dataSize + 8;
                memcpy(record->dParm, data, dataSize);

                if (record->iType == EMR_BITBLT || record->iType == EMR_STRETCHBLT)
                    SetStretchBltMode(metafile->playback_dc, STRETCH_HALFTONE);

                if(PlayEnhMetaFileRecord(metafile->playback_dc, metafile->handle_table,
                        record, metafile->handle_count) == 0)
                    ERR("PlayEnhMetaFileRecord failed\n");

                if (recordType == EMR_SAVEDC)
                    real_metafile->saved_levels++;
                if (recordType == EMR_EXTSELECTCLIPRGN || recordType == EMR_SELECTCLIPPATH || recordType == EMR_RESTOREDC)
                    metafile_clip_dc(real_metafile, RGN_AND);

                free(record);
            }
            else
                return OutOfMemory;
        }
    }
    else
    {
        EmfPlusRecordHeader *header = (EmfPlusRecordHeader*)(data)-1;

        METAFILE_PlaybackReleaseDC((GpMetafile*)metafile);

        switch(recordType)
        {
        case EmfPlusRecordTypeHeader:
        case EmfPlusRecordTypeEndOfFile:
            break;
        case EmfPlusRecordTypeGetDC:
            METAFILE_PlaybackGetDC((GpMetafile*)metafile);
            break;
        case EmfPlusRecordTypeClear:
        {
            EmfPlusClear *record = (EmfPlusClear*)header;

            if (dataSize != sizeof(record->Color))
                return InvalidParameter;

            return GdipGraphicsClear(metafile->playback_graphics, record->Color);
        }
        case EmfPlusRecordTypeFillRects:
        {
            EmfPlusFillRects *record = (EmfPlusFillRects*)header;
            GpBrush *brush, *temp_brush=NULL;
            GpRectF *rects, *temp_rects=NULL;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(EmfPlusFillRects))
                return InvalidParameter;

            /* KernelEx-NG (build NEXT): the product could overflow */
            if (record->Count > (dataSize + sizeof(EmfPlusRecordHeader) - sizeof(EmfPlusFillRects)) /
                    ((flags & 0x4000) ? sizeof(EmfPlusRect) : sizeof(GpRectF)))
                return InvalidParameter;

            if (flags & 0x8000)
            {
                stat = play_solid_fill(real_metafile, record->BrushID, (GpSolidFill **)&temp_brush);
                brush = temp_brush;
            }
            else
            {
                if (record->BrushID >= EmfPlusObjectTableSize ||
                        real_metafile->objtable[record->BrushID].type != ObjectTypeBrush)
                    return InvalidParameter;

                brush = real_metafile->objtable[record->BrushID].u.brush;
                stat = Ok;
            }

            if (stat == Ok)
            {
                if (flags & 0x4000)
                {
                    EmfPlusRect *int_rects = (EmfPlusRect*)(record+1);
                    int i;

                    rects = temp_rects = calloc(record->Count, sizeof(GpRectF));
                    if (rects)
                    {
                        for (i=0; i<record->Count; i++)
                        {
                            rects[i].X = int_rects[i].X;
                            rects[i].Y = int_rects[i].Y;
                            rects[i].Width = int_rects[i].Width;
                            rects[i].Height = int_rects[i].Height;
                        }
                    }
                    else
                        stat = OutOfMemory;
                }
                else
                    rects = (GpRectF*)(record+1);
            }

            if (stat == Ok)
            {
                stat = GdipFillRectangles(metafile->playback_graphics, brush, rects, record->Count);
            }

            GdipDeleteBrush(temp_brush);
            free(temp_rects);

            return stat;
        }
        case EmfPlusRecordTypeSetClipRect:
        {
            EmfPlusSetClipRect *record = (EmfPlusSetClipRect*)header;
            CombineMode mode = (CombineMode)((flags >> 8) & 0xf);
            GpRegion *region;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(*record))
                return InvalidParameter;

            stat = GdipCreateRegionRect(&record->ClipRect, &region);

            if (stat == Ok)
            {
                stat = metafile_set_clip_region(real_metafile, region, mode);
                GdipDeleteRegion(region);
            }

            return stat;
        }
        case EmfPlusRecordTypeSetClipRegion:
        {
            CombineMode mode = (flags >> 8) & 0xf;
            BYTE regionid = flags & 0xff;
            GpRegion *region;

            if (dataSize != 0)
                return InvalidParameter;

            if (regionid >= EmfPlusObjectTableSize || real_metafile->objtable[regionid].type != ObjectTypeRegion)
                return InvalidParameter;

            stat = GdipCloneRegion(real_metafile->objtable[regionid].u.region, &region);
            if (stat == Ok)
            {
                stat = metafile_set_clip_region(real_metafile, region, mode);
                GdipDeleteRegion(region);
            }

            return stat;
        }
        case EmfPlusRecordTypeSetClipPath:
        {
            CombineMode mode = (flags >> 8) & 0xf;
            BYTE pathid = flags & 0xff;
            GpRegion *region;

            if (dataSize != 0)
                return InvalidParameter;

            if (pathid >= EmfPlusObjectTableSize || real_metafile->objtable[pathid].type != ObjectTypePath)
                return InvalidParameter;

            stat = GdipCreateRegionPath(real_metafile->objtable[pathid].u.path, &region);
            if (stat == Ok)
            {
                stat = metafile_set_clip_region(real_metafile, region, mode);
                GdipDeleteRegion(region);
            }

            return stat;
        }
        case EmfPlusRecordTypeSetPageTransform:
        {
            EmfPlusSetPageTransform *record = (EmfPlusSetPageTransform*)header;
            GpUnit unit = (GpUnit)flags;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(EmfPlusSetPageTransform))
                return InvalidParameter;

            real_metafile->page_unit = unit;
            real_metafile->page_scale = record->PageScale;

            return METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }
        case EmfPlusRecordTypeSetWorldTransform:
        {
            EmfPlusSetWorldTransform *record = (EmfPlusSetWorldTransform*)header;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(EmfPlusSetWorldTransform))
                return InvalidParameter;

            memcpy(real_metafile->world_transform->matrix, record->MatrixData, sizeof(record->MatrixData));

            return METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }
        case EmfPlusRecordTypeScaleWorldTransform:
        {
            EmfPlusScaleWorldTransform *record = (EmfPlusScaleWorldTransform*)header;
            MatrixOrder order = (flags & 0x2000) ? MatrixOrderAppend : MatrixOrderPrepend;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(EmfPlusScaleWorldTransform))
                return InvalidParameter;

            GdipScaleMatrix(real_metafile->world_transform, record->Sx, record->Sy, order);

            return METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }
        case EmfPlusRecordTypeMultiplyWorldTransform:
        {
            EmfPlusMultiplyWorldTransform *record = (EmfPlusMultiplyWorldTransform*)header;
            MatrixOrder order = (flags & 0x2000) ? MatrixOrderAppend : MatrixOrderPrepend;
            GpMatrix matrix;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(EmfPlusMultiplyWorldTransform))
                return InvalidParameter;

            memcpy(matrix.matrix, record->MatrixData, sizeof(matrix.matrix));

            GdipMultiplyMatrix(real_metafile->world_transform, &matrix, order);

            return METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }
        case EmfPlusRecordTypeRotateWorldTransform:
        {
            EmfPlusRotateWorldTransform *record = (EmfPlusRotateWorldTransform*)header;
            MatrixOrder order = (flags & 0x2000) ? MatrixOrderAppend : MatrixOrderPrepend;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(EmfPlusRotateWorldTransform))
                return InvalidParameter;

            GdipRotateMatrix(real_metafile->world_transform, record->Angle, order);

            return METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }
        case EmfPlusRecordTypeTranslateWorldTransform:
        {
            EmfPlusTranslateWorldTransform *record = (EmfPlusTranslateWorldTransform*)header;
            MatrixOrder order = (flags & 0x2000) ? MatrixOrderAppend : MatrixOrderPrepend;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(EmfPlusTranslateWorldTransform))
                return InvalidParameter;

            GdipTranslateMatrix(real_metafile->world_transform, record->dx, record->dy, order);

            return METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }
        case EmfPlusRecordTypeResetWorldTransform:
        {
            GdipSetMatrixElements(real_metafile->world_transform, 1.0, 0.0, 0.0, 1.0, 0.0, 0.0);

            return METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }
        case EmfPlusRecordTypeBeginContainer:
        {
            EmfPlusBeginContainer *record = (EmfPlusBeginContainer*)header;
            container* cont;
            GpUnit unit;
            REAL scale_x, scale_y;
            GpRectF scaled_srcrect;
            GpMatrix transform;

            if (dataSize + sizeof(EmfPlusRecordHeader) < sizeof(*record))   /* KernelEx-NG (build NEXT) */
                return InvalidParameter;

            cont = calloc(1, sizeof(*cont));
            if (!cont)
                return OutOfMemory;

            stat = GdipCloneRegion(metafile->clip, &cont->clip);
            if (stat != Ok)
            {
                free(cont);
                return stat;
            }

            stat = GdipBeginContainer2(metafile->playback_graphics, &cont->state);

            if (stat != Ok)
            {
                GdipDeleteRegion(cont->clip);
                free(cont);
                return stat;
            }

            cont->id = record->StackIndex;
            cont->type = BEGIN_CONTAINER;
            cont->world_transform = *metafile->world_transform;
            cont->page_unit = metafile->page_unit;
            cont->page_scale = metafile->page_scale;
            list_add_head(&real_metafile->containers, &cont->entry);

            unit = record->Header.Flags & 0xff;

            scale_x = units_to_pixels(1.0, unit, metafile->image.xres, metafile->printer_display);
            scale_y = units_to_pixels(1.0, unit, metafile->image.yres, metafile->printer_display);

            scaled_srcrect.X = scale_x * record->SrcRect.X;
            scaled_srcrect.Y = scale_y * record->SrcRect.Y;
            scaled_srcrect.Width = scale_x * record->SrcRect.Width;
            scaled_srcrect.Height = scale_y * record->SrcRect.Height;

            transform.matrix[0] = record->DestRect.Width / scaled_srcrect.Width;
            transform.matrix[1] = 0.0;
            transform.matrix[2] = 0.0;
            transform.matrix[3] = record->DestRect.Height / scaled_srcrect.Height;
            transform.matrix[4] = record->DestRect.X - scaled_srcrect.X;
            transform.matrix[5] = record->DestRect.Y - scaled_srcrect.Y;

            GdipMultiplyMatrix(real_metafile->world_transform, &transform, MatrixOrderPrepend);

            return METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }
        case EmfPlusRecordTypeBeginContainerNoParams:
        case EmfPlusRecordTypeSave:
        {
            EmfPlusContainerRecord *record = (EmfPlusContainerRecord*)header;
            container* cont;

            if (dataSize < sizeof(record->StackIndex))   /* KernelEx-NG (build NEXT) */
                return InvalidParameter;

            cont = calloc(1, sizeof(*cont));
            if (!cont)
                return OutOfMemory;

            stat = GdipCloneRegion(metafile->clip, &cont->clip);
            if (stat != Ok)
            {
                free(cont);
                return stat;
            }

            if (recordType == EmfPlusRecordTypeBeginContainerNoParams)
                stat = GdipBeginContainer2(metafile->playback_graphics, &cont->state);
            else
                stat = GdipSaveGraphics(metafile->playback_graphics, &cont->state);

            if (stat != Ok)
            {
                GdipDeleteRegion(cont->clip);
                free(cont);
                return stat;
            }

            cont->id = record->StackIndex;
            if (recordType == EmfPlusRecordTypeBeginContainerNoParams)
                cont->type = BEGIN_CONTAINER;
            else
                cont->type = SAVE_GRAPHICS;
            cont->world_transform = *metafile->world_transform;
            cont->page_unit = metafile->page_unit;
            cont->page_scale = metafile->page_scale;
            list_add_head(&real_metafile->containers, &cont->entry);

            break;
        }
        case EmfPlusRecordTypeEndContainer:
        case EmfPlusRecordTypeRestore:
        {
            EmfPlusContainerRecord *record = (EmfPlusContainerRecord*)header;
            container* cont;
            enum container_type type;
            BOOL found=FALSE;

            if (dataSize < sizeof(record->StackIndex))   /* KernelEx-NG (build NEXT) */
                return InvalidParameter;

            if (recordType == EmfPlusRecordTypeEndContainer)
                type = BEGIN_CONTAINER;
            else
                type = SAVE_GRAPHICS;

            LIST_FOR_EACH_ENTRY(cont, &real_metafile->containers, container, entry)
            {
                if (cont->id == record->StackIndex && cont->type == type)
                {
                    found = TRUE;
                    break;
                }
            }

            if (found)
            {
                container* cont2;

                /* pop any newer items on the stack */
                while ((cont2 = LIST_ENTRY(list_head(&real_metafile->containers), container, entry)) != cont)
                {
                    list_remove(&cont2->entry);
                    GdipDeleteRegion(cont2->clip);
                    free(cont2);
                }

                if (type == BEGIN_CONTAINER)
                    GdipEndContainer(real_metafile->playback_graphics, cont->state);
                else
                    GdipRestoreGraphics(real_metafile->playback_graphics, cont->state);

                *real_metafile->world_transform = cont->world_transform;
                real_metafile->page_unit = cont->page_unit;
                real_metafile->page_scale = cont->page_scale;
                GdipCombineRegionRegion(real_metafile->clip, cont->clip, CombineModeReplace);

                list_remove(&cont->entry);
                GdipDeleteRegion(cont->clip);
                free(cont);
            }

            break;
        }
        case EmfPlusRecordTypeSetPixelOffsetMode:
        {
            return GdipSetPixelOffsetMode(real_metafile->playback_graphics, flags & 0xff);
        }
        case EmfPlusRecordTypeSetCompositingQuality:
        {
            return GdipSetCompositingQuality(real_metafile->playback_graphics, flags & 0xff);
        }
        case EmfPlusRecordTypeSetInterpolationMode:
        {
            return GdipSetInterpolationMode(real_metafile->playback_graphics, flags & 0xff);
        }
        case EmfPlusRecordTypeSetTextRenderingHint:
        {
            return GdipSetTextRenderingHint(real_metafile->playback_graphics, flags & 0xff);
        }
        case EmfPlusRecordTypeSetAntiAliasMode:
        {
            return GdipSetSmoothingMode(real_metafile->playback_graphics, (flags >> 1) & 0xff);
        }
        case EmfPlusRecordTypeSetCompositingMode:
        {
            return GdipSetCompositingMode(real_metafile->playback_graphics, flags & 0xff);
        }
        case EmfPlusRecordTypeObject:
        {
            return METAFILE_PlaybackObject(real_metafile, flags, dataSize, data);
        }
        case EmfPlusRecordTypeDrawImage:
        {
            EmfPlusDrawImage *draw = (EmfPlusDrawImage *)header;
            GpImageAttributes *attributes;
            BYTE image = flags & 0xff;
            GpPointF points[3];

            if (image >= EmfPlusObjectTableSize || real_metafile->objtable[image].type != ObjectTypeImage)
                return InvalidParameter;

            if (dataSize != FIELD_OFFSET(EmfPlusDrawImage, RectData) - sizeof(EmfPlusRecordHeader) +
                    (flags & 0x4000 ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)))
                return InvalidParameter;

            if (metafile_get_image_attributes(real_metafile, draw->ImageAttributesID, &attributes) != Ok)
                return InvalidParameter;

            if (flags & 0x4000) /* C */
            {
                points[0].X = draw->RectData.rect.X;
                points[0].Y = draw->RectData.rect.Y;
                points[1].X = points[0].X + draw->RectData.rect.Width;
                points[1].Y = points[0].Y;
                points[2].X = points[0].X;   /* KernelEx-NG (build NEXT): the lower left corner */
                points[2].Y = points[1].Y + draw->RectData.rect.Height;
            }
            else
            {
                points[0].X = draw->RectData.rectF.X;
                points[0].Y = draw->RectData.rectF.Y;
                points[1].X = points[0].X + draw->RectData.rectF.Width;
                points[1].Y = points[0].Y;
                points[2].X = points[0].X;   /* KernelEx-NG (build NEXT): the lower left corner */
                points[2].Y = points[1].Y + draw->RectData.rectF.Height;
            }

            return GdipDrawImagePointsRect(real_metafile->playback_graphics, real_metafile->objtable[image].u.image,
                points, 3, draw->SrcRect.X, draw->SrcRect.Y, draw->SrcRect.Width, draw->SrcRect.Height, draw->SrcUnit,
                attributes, NULL, NULL);
        }
        case EmfPlusRecordTypeDrawImagePoints:
        {
            EmfPlusDrawImagePoints *draw = (EmfPlusDrawImagePoints *)header;
            static const UINT fixed_part_size = FIELD_OFFSET(EmfPlusDrawImagePoints, PointData) -
                FIELD_OFFSET(EmfPlusDrawImagePoints, ImageAttributesID);
            BYTE image = flags & 0xff;
            GpImageAttributes *attributes;
            GpPointF points[3];
            unsigned int i;
            UINT size;

            if (image >= EmfPlusObjectTableSize || real_metafile->objtable[image].type != ObjectTypeImage)
                return InvalidParameter;

            if (dataSize <= fixed_part_size)
                return InvalidParameter;
            dataSize -= fixed_part_size;

            if (metafile_get_image_attributes(real_metafile, draw->ImageAttributesID, &attributes) != Ok)
                return InvalidParameter;

            if (draw->count != 3)
                return InvalidParameter;

            if ((flags >> 13) & 1) /* E */
                FIXME("image effects are not supported.\n");

            if ((flags >> 11) & 1) /* P */
                size = sizeof(EmfPlusPointR7) * draw->count;
            else if ((flags >> 14) & 1) /* C */
                size = sizeof(EmfPlusPoint) * draw->count;
            else
                size = sizeof(EmfPlusPointF) * draw->count;

            if (dataSize != size)
                return InvalidParameter;

            if ((flags >> 11) & 1) /* P */
            {
                points[0].X = draw->PointData.pointsR[0].X;
                points[0].Y = draw->PointData.pointsR[0].Y;
                for (i = 1; i < 3; i++)
                {
                    points[i].X = points[i-1].X + draw->PointData.pointsR[i].X;
                    points[i].Y = points[i-1].Y + draw->PointData.pointsR[i].Y;
                }
            }
            else if ((flags >> 14) & 1) /* C */
            {
                for (i = 0; i < 3; i++)
                {
                    points[i].X = draw->PointData.points[i].X;
                    points[i].Y = draw->PointData.points[i].Y;
                }
            }
            else
                memcpy(points, draw->PointData.pointsF, sizeof(points));

            return GdipDrawImagePointsRect(real_metafile->playback_graphics, real_metafile->objtable[image].u.image,
                points, 3, draw->SrcRect.X, draw->SrcRect.Y, draw->SrcRect.Width, draw->SrcRect.Height, draw->SrcUnit,
                attributes, NULL, NULL);
        }
        case EmfPlusRecordTypeFillPath:
        {
            EmfPlusFillPath *fill = (EmfPlusFillPath *)header;
            GpSolidFill *solidfill = NULL;
            BYTE path = flags & 0xff;
            GpBrush *brush;

            if (path >= EmfPlusObjectTableSize || real_metafile->objtable[path].type != ObjectTypePath)
                return InvalidParameter;

            if (dataSize != sizeof(fill->data.BrushId))
                return InvalidParameter;

            if (flags & 0x8000)
            {
                stat = play_solid_fill(real_metafile, fill->data.Color, &solidfill);
                if (stat != Ok)
                    return stat;
                brush = (GpBrush *)solidfill;
            }
            else
            {
                if (fill->data.BrushId >= EmfPlusObjectTableSize ||
                        real_metafile->objtable[fill->data.BrushId].type != ObjectTypeBrush)
                    return InvalidParameter;

                brush = real_metafile->objtable[fill->data.BrushId].u.brush;
            }

            stat = GdipFillPath(real_metafile->playback_graphics, brush, real_metafile->objtable[path].u.path);
            GdipDeleteBrush((GpBrush *)solidfill);
            return stat;
        }
        case EmfPlusRecordTypeFillClosedCurve:
        {
            static const UINT fixed_part_size = FIELD_OFFSET(EmfPlusFillClosedCurve, PointData) -
                sizeof(EmfPlusRecordHeader);
            EmfPlusFillClosedCurve *fill = (EmfPlusFillClosedCurve *)header;
            GpSolidFill *solidfill = NULL;
            GpFillMode mode;
            GpBrush *brush;
            GpPointF *points;

            if (dataSize <= fixed_part_size)
                return InvalidParameter;

            if (fill->Count == 0)
                return InvalidParameter;

            mode = flags & 0x2000 ? FillModeWinding : FillModeAlternate; /* W; KernelEx-NG (build NEXT): it was bit 9 */

            if (flags & 0x8000) /* S */
            {
                stat = play_solid_fill(real_metafile, fill->BrushId, &solidfill);
                if (stat != Ok)
                    return stat;
                brush = (GpBrush *)solidfill;
            }
            else
            {
                if (fill->BrushId >= EmfPlusObjectTableSize ||
                        real_metafile->objtable[fill->BrushId].type != ObjectTypeBrush)
                    return InvalidParameter;

                brush = real_metafile->objtable[fill->BrushId].u.brush;
            }

            /* KernelEx-NG (build NEXT) */
            stat = metafile_read_points(flags, fill->Count, (const BYTE *)&fill->PointData, dataSize - fixed_part_size, &points);
            if (stat == Ok)
            {
                stat = GdipFillClosedCurve2(real_metafile->playback_graphics, brush, points, fill->Count, fill->Tension, mode);
                free(points);
            }

            GdipDeleteBrush((GpBrush *)solidfill);
            return stat;
        }
        case EmfPlusRecordTypeFillEllipse:
        {
            EmfPlusFillEllipse *fill = (EmfPlusFillEllipse *)header;
            GpSolidFill *solidfill = NULL;
            GpBrush *brush;

            if (dataSize <= FIELD_OFFSET(EmfPlusFillEllipse, RectData) - sizeof(EmfPlusRecordHeader))
                return InvalidParameter;
            dataSize -= FIELD_OFFSET(EmfPlusFillEllipse, RectData) - sizeof(EmfPlusRecordHeader);

            if (dataSize < (flags & 0x4000 ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)))  /* earlier builds wrote too much */
                return InvalidParameter;

            if (flags & 0x8000)
            {
                stat = play_solid_fill(real_metafile, fill->BrushId, &solidfill);
                if (stat != Ok)
                    return stat;
                brush = (GpBrush *)solidfill;
            }
            else
            {
                if (fill->BrushId >= EmfPlusObjectTableSize ||
                        real_metafile->objtable[fill->BrushId].type != ObjectTypeBrush)
                    return InvalidParameter;

                brush = real_metafile->objtable[fill->BrushId].u.brush;
            }

            if (flags & 0x4000)
                stat = GdipFillEllipseI(real_metafile->playback_graphics, brush, fill->RectData.rect.X,
                    fill->RectData.rect.Y, fill->RectData.rect.Width, fill->RectData.rect.Height);
            else
                stat = GdipFillEllipse(real_metafile->playback_graphics, brush, fill->RectData.rectF.X,
                    fill->RectData.rectF.Y, fill->RectData.rectF.Width, fill->RectData.rectF.Height);

            GdipDeleteBrush((GpBrush *)solidfill);
            return stat;
        }
        case EmfPlusRecordTypeFillPie:
        {
            EmfPlusFillPie *fill = (EmfPlusFillPie *)header;
            GpSolidFill *solidfill = NULL;
            GpBrush *brush;

            if (dataSize <= FIELD_OFFSET(EmfPlusFillPie, RectData) - sizeof(EmfPlusRecordHeader))
                return InvalidParameter;
            dataSize -= FIELD_OFFSET(EmfPlusFillPie, RectData) - sizeof(EmfPlusRecordHeader);

            if (dataSize < (flags & 0x4000 ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)))  /* earlier builds wrote too much */
                return InvalidParameter;

            if (flags & 0x8000) /* S */
            {
                stat = play_solid_fill(real_metafile, fill->BrushId, &solidfill);
                if (stat != Ok)
                    return stat;
                brush = (GpBrush *)solidfill;
            }
            else
            {
                if (fill->BrushId >= EmfPlusObjectTableSize ||
                        real_metafile->objtable[fill->BrushId].type != ObjectTypeBrush)
                    return InvalidParameter;

                brush = real_metafile->objtable[fill->BrushId].u.brush;
            }

            if (flags & 0x4000) /* C */
                stat = GdipFillPieI(real_metafile->playback_graphics, brush, fill->RectData.rect.X,
                    fill->RectData.rect.Y, fill->RectData.rect.Width, fill->RectData.rect.Height,
                    fill->StartAngle, fill->SweepAngle);
            else
                stat = GdipFillPie(real_metafile->playback_graphics, brush, fill->RectData.rectF.X,
                    fill->RectData.rectF.Y, fill->RectData.rectF.Width, fill->RectData.rectF.Height,
                    fill->StartAngle, fill->SweepAngle);

            GdipDeleteBrush((GpBrush *)solidfill);
            return stat;
        }
        case EmfPlusRecordTypeDrawPath:
        {
            EmfPlusDrawPath *draw = (EmfPlusDrawPath *)header;
            BYTE path = flags & 0xff;

            if (dataSize != sizeof(draw->PenId))
                return InvalidParameter;

            if (path >= EmfPlusObjectTableSize || draw->PenId >= EmfPlusObjectTableSize)
                return InvalidParameter;

            if (real_metafile->objtable[path].type != ObjectTypePath ||
                    real_metafile->objtable[draw->PenId].type != ObjectTypePen)
                return InvalidParameter;

            return GdipDrawPath(real_metafile->playback_graphics, real_metafile->objtable[draw->PenId].u.pen,
                real_metafile->objtable[path].u.path);
        }
        case EmfPlusRecordTypeDrawArc:
        {
            EmfPlusDrawArc *draw = (EmfPlusDrawArc *)header;
            BYTE pen = flags & 0xff;

            if (pen >= EmfPlusObjectTableSize || real_metafile->objtable[pen].type != ObjectTypePen)
                return InvalidParameter;

            if (dataSize != FIELD_OFFSET(EmfPlusDrawArc, RectData) - sizeof(EmfPlusRecordHeader) +
                    (flags & 0x4000 ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)))
                return InvalidParameter;

            if (flags & 0x4000) /* C */
                return GdipDrawArcI(real_metafile->playback_graphics, real_metafile->objtable[pen].u.pen,
                    draw->RectData.rect.X, draw->RectData.rect.Y, draw->RectData.rect.Width,
                    draw->RectData.rect.Height, draw->StartAngle, draw->SweepAngle);
            else
                return GdipDrawArc(real_metafile->playback_graphics, real_metafile->objtable[pen].u.pen,
                    draw->RectData.rectF.X, draw->RectData.rectF.Y, draw->RectData.rectF.Width,
                    draw->RectData.rectF.Height, draw->StartAngle, draw->SweepAngle);
        }
        case EmfPlusRecordTypeDrawEllipse:
        {
            EmfPlusDrawEllipse *draw = (EmfPlusDrawEllipse *)header;
            BYTE pen = flags & 0xff;

            if (pen >= EmfPlusObjectTableSize || real_metafile->objtable[pen].type != ObjectTypePen)
                return InvalidParameter;

            if (dataSize < (flags & 0x4000 ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)))  /* earlier builds wrote too much */
                return InvalidParameter;

            if (flags & 0x4000) /* C */
                return GdipDrawEllipseI(real_metafile->playback_graphics, real_metafile->objtable[pen].u.pen,
                    draw->RectData.rect.X, draw->RectData.rect.Y, draw->RectData.rect.Width,
                    draw->RectData.rect.Height);
            else
                return GdipDrawEllipse(real_metafile->playback_graphics, real_metafile->objtable[pen].u.pen,
                    draw->RectData.rectF.X, draw->RectData.rectF.Y, draw->RectData.rectF.Width,
                    draw->RectData.rectF.Height);
        }
        case EmfPlusRecordTypeDrawPie:
        {
            EmfPlusDrawPie *draw = (EmfPlusDrawPie *)header;
            BYTE pen = flags & 0xff;

            if (pen >= EmfPlusObjectTableSize || real_metafile->objtable[pen].type != ObjectTypePen)
                return InvalidParameter;

            if (dataSize != FIELD_OFFSET(EmfPlusDrawPie, RectData) - sizeof(EmfPlusRecordHeader) +
                    (flags & 0x4000 ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)))
                return InvalidParameter;

            if (flags & 0x4000) /* C */
                return GdipDrawPieI(real_metafile->playback_graphics, real_metafile->objtable[pen].u.pen,
                    draw->RectData.rect.X, draw->RectData.rect.Y, draw->RectData.rect.Width,
                    draw->RectData.rect.Height, draw->StartAngle, draw->SweepAngle);
            else
                return GdipDrawPie(real_metafile->playback_graphics, real_metafile->objtable[pen].u.pen,
                    draw->RectData.rectF.X, draw->RectData.rectF.Y, draw->RectData.rectF.Width,
                    draw->RectData.rectF.Height, draw->StartAngle, draw->SweepAngle);
        }
        case EmfPlusRecordTypeDrawRects:
        {
            EmfPlusDrawRects *draw = (EmfPlusDrawRects *)header;
            BYTE pen = flags & 0xff;
            GpRectF *rects = NULL;

            if (pen >= EmfPlusObjectTableSize || real_metafile->objtable[pen].type != ObjectTypePen)
                return InvalidParameter;

            if (dataSize <= FIELD_OFFSET(EmfPlusDrawRects, RectData) - sizeof(EmfPlusRecordHeader))
                return InvalidParameter;
            dataSize -= FIELD_OFFSET(EmfPlusDrawRects, RectData) - sizeof(EmfPlusRecordHeader);

            if (draw->Count > dataSize / sizeof(EmfPlusRect) || dataSize != draw->Count * (flags & 0x4000 ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)))
                return InvalidParameter;

            if (flags & 0x4000)
            {
                DWORD i;

                rects = malloc(draw->Count * sizeof(*rects));
                if (!rects)
                    return OutOfMemory;

                for (i = 0; i < draw->Count; i++)
                {
                    rects[i].X = draw->RectData.rect[i].X;
                    rects[i].Y = draw->RectData.rect[i].Y;
                    rects[i].Width = draw->RectData.rect[i].Width;
                    rects[i].Height = draw->RectData.rect[i].Height;
                }
            }

            stat = GdipDrawRectangles(real_metafile->playback_graphics, real_metafile->objtable[pen].u.pen,
                    rects ? rects : (GpRectF *)draw->RectData.rectF, draw->Count);
            free(rects);
            return stat;
        }
        case EmfPlusRecordTypeDrawDriverString:
        {
            GpBrush *brush;
            DWORD expected_size;
            UINT16 *text;
            PointF *positions;
            GpSolidFill *solidfill = NULL;
            void* alignedmem = NULL;
            GpMatrix *matrix = NULL;
            BYTE font = flags & 0xff;
            EmfPlusDrawDriverString *draw = (EmfPlusDrawDriverString*)header;

            if (font >= EmfPlusObjectTableSize ||
                    real_metafile->objtable[font].type != ObjectTypeFont)
                return InvalidParameter;

            expected_size = FIELD_OFFSET(EmfPlusDrawDriverString, VariableData) -
                sizeof(EmfPlusRecordHeader);
            if (dataSize < expected_size || draw->GlyphCount <= 0 ||
                    draw->GlyphCount > dataSize / (sizeof(*text) + sizeof(*positions)))   /* KernelEx-NG (build NEXT) */
                return InvalidParameter;

            expected_size += draw->GlyphCount * (sizeof(*text) + sizeof(*positions));
            if (draw->MatrixPresent)
                expected_size += sizeof(*matrix);

            /* Pad expected size to DWORD alignment. */
            expected_size = (expected_size + 3) & ~3;

            if (dataSize != expected_size)
                return InvalidParameter;

            if (flags & 0x8000)
            {
                stat = play_solid_fill(real_metafile, draw->brush.Color, &solidfill);

                if (stat != Ok)
                    return InvalidParameter;

                brush = (GpBrush*)solidfill;
            }
            else
            {
                if (draw->brush.BrushId >= EmfPlusObjectTableSize ||
                        real_metafile->objtable[draw->brush.BrushId].type != ObjectTypeBrush)
                    return InvalidParameter;

                brush = real_metafile->objtable[draw->brush.BrushId].u.brush;
            }

            text = (UINT16*)&draw->VariableData[0];

            /* If GlyphCount is odd, all subsequent fields will be 2-byte
               aligned rather than 4-byte aligned, which may lead to access
               issues. Handle this case by making our own copy of positions. */
            if (draw->GlyphCount % 2)
            {
                SIZE_T alloc_size = draw->GlyphCount * sizeof(*positions);

                if (draw->MatrixPresent)
                    alloc_size += sizeof(*matrix);

                positions = alignedmem = malloc(alloc_size);
                if (!positions)
                {
                    GdipDeleteBrush((GpBrush*)solidfill);
                    return OutOfMemory;
                }

                memcpy(positions, &text[draw->GlyphCount], alloc_size);
            }
            else
                positions = (PointF*)&text[draw->GlyphCount];

            if (draw->MatrixPresent)
                matrix = (GpMatrix*)&positions[draw->GlyphCount];

            stat = GdipDrawDriverString(real_metafile->playback_graphics, text, draw->GlyphCount,
                    real_metafile->objtable[font].u.font, brush, positions,
                    draw->DriverStringOptionsFlags, matrix);

            GdipDeleteBrush((GpBrush*)solidfill);
            free(alignedmem);

            return stat;
        }
        case EmfPlusRecordTypeFillRegion:
        {
            EmfPlusFillRegion * const fill = (EmfPlusFillRegion*)header;
            GpSolidFill *solidfill = NULL;
            GpBrush *brush;
            BYTE region = flags & 0xff;

            if (dataSize != sizeof(EmfPlusFillRegion) - sizeof(EmfPlusRecordHeader))
                return InvalidParameter;

            if (region >= EmfPlusObjectTableSize ||
                    real_metafile->objtable[region].type != ObjectTypeRegion)
                return InvalidParameter;

            if (flags & 0x8000)
            {
                stat = play_solid_fill(real_metafile, fill->data.Color, &solidfill);
                if (stat != Ok)
                    return stat;
                brush = (GpBrush*)solidfill;
            }
            else
            {
                if (fill->data.BrushId >= EmfPlusObjectTableSize ||
                        real_metafile->objtable[fill->data.BrushId].type != ObjectTypeBrush)
                    return InvalidParameter;

                brush = real_metafile->objtable[fill->data.BrushId].u.brush;
            }

            stat = GdipFillRegion(real_metafile->playback_graphics, brush,
                real_metafile->objtable[region].u.region);
            GdipDeleteBrush((GpBrush*)solidfill);

            return stat;
        }
        case EmfPlusRecordTypeDrawLines:
        case EmfPlusRecordTypeFillPolygon:
        case EmfPlusRecordTypeDrawBeziers:
        case EmfPlusRecordTypeDrawCurve:
        case EmfPlusRecordTypeDrawClosedCurve:
            return metafile_play_points(real_metafile, recordType, flags, dataSize, data);
        case EmfPlusRecordTypeDrawString:
            return metafile_play_string(real_metafile, flags, dataSize, data);
        case EmfPlusRecordTypeResetClip:   /* KernelEx-NG (build NEXT) */
            GdipSetInfinite(real_metafile->clip);
            return METAFILE_PlaybackUpdateClip(real_metafile);
        case EmfPlusRecordTypeOffsetClip:   /* KernelEx-NG (build NEXT): the clip is kept in device units */
        {
            const REAL *offset = (const REAL *)data;
            GpPointF pt[2] = {{0.0, 0.0}, {0.0, 0.0}};

            if (dataSize < 2 * sizeof(REAL))
                return InvalidParameter;
            pt[1].X = offset[0];
            pt[1].Y = offset[1];
            GdipTransformPoints(real_metafile->playback_graphics, CoordinateSpaceDevice, CoordinateSpaceWorld, pt, 2);
            GdipTranslateRegion(real_metafile->clip, pt[1].X - pt[0].X, pt[1].Y - pt[0].Y);
            return METAFILE_PlaybackUpdateClip(real_metafile);
        }
        default:
            FIXME("Not implemented for record type %x\n", recordType);
            return NotImplemented;
        }
    }

    return Ok;
}

struct enum_metafile_data
{
    EnumerateMetafileProc callback;
    void *callback_data;
    GpMetafile *metafile;
    UINT left;          /* KernelEx-NG (build NEXT): bytes of the file from this record on */
    BOOL damaged;
};

static BOOL header_fits(const ENHMETAHEADER3 *header);

static int CALLBACK enum_metafile_proc(HDC hDC, HANDLETABLE *lpHTable, const ENHMETARECORD *lpEMFR,
    int nObj, LPARAM lpData)
{
    BOOL ret;
    struct enum_metafile_data *data = (struct enum_metafile_data*)lpData;
    const BYTE* pStr;

    /* KernelEx-NG (build NEXT): a length that is no length (0 to 7 became 4 GB below, and the rest was read from the middle of a
     * record) or reaches behind the file ends the picture. As in Microsoft's GDI+, what came before is drawn, and drawing fails. */
    if (lpEMFR->nSize < 8 || (lpEMFR->nSize & 3) || lpEMFR->nSize > data->left)
    {
        data->damaged = TRUE;
        return 0;
    }
    data->left -= lpEMFR->nSize;

    data->metafile->handle_table = lpHTable;
    data->metafile->handle_count = nObj;

    /* First check for an EMF+ record. */
    if (lpEMFR->iType == EMR_GDICOMMENT)
    {
        const EMRGDICOMMENT *comment = (const EMRGDICOMMENT*)lpEMFR;

        /* KernelEx-NG (build NEXT): not more than the record holds */
        UINT size = comment->emr.nSize < FIELD_OFFSET(EMRGDICOMMENT, Data) ? 0 :
            min(comment->cbData, comment->emr.nSize - FIELD_OFFSET(EMRGDICOMMENT, Data));

        if (size >= 4 && memcmp(comment->Data, "EMF+", 4) == 0)
        {
            UINT offset = 4;

            while (offset + sizeof(EmfPlusRecordHeader) <= size)
            {
                const EmfPlusRecordHeader *record = (const EmfPlusRecordHeader*)&comment->Data[offset];

                /* KernelEx-NG (build NEXT): a size of 0 made this loop endless, a large one read behind the comment */
                if (record->Size < sizeof(*record) || record->Size > size - offset ||
                        record->DataSize > record->Size - sizeof(*record))
                    break;

                if (record->DataSize)
                    pStr = (const BYTE*)(record+1);
                else
                    pStr = NULL;

                ret = data->callback(record->Type, record->Flags, record->DataSize,
                    pStr, data->callback_data);

                if (!ret)
                    return 0;

                offset += record->Size;
            }

            return 1;
        }
    }

    /* KernelEx-NG (build NEXT): types that do not exist are passed over; the numbers of EMF+ records belong into comments only */
    if (lpEMFR->iType < EMR_MIN || lpEMFR->iType > EMR_MAX)
        return 1;

    if (lpEMFR->nSize != 8)
        pStr = (const BYTE*)lpEMFR->dParm;
    else
        pStr = NULL;

    return data->callback(lpEMFR->iType, 0, lpEMFR->nSize-8,
        pStr, data->callback_data);
}

GpStatus WINGDIPAPI GdipEnumerateMetafileSrcRectDestPoints(GpGraphics *graphics,
    GDIPCONST GpMetafile *metafile, GDIPCONST GpPointF *destPoints, INT count,
    GDIPCONST GpRectF *srcRect, Unit srcUnit, EnumerateMetafileProc callback,
    VOID *callbackData, GDIPCONST GpImageAttributes *imageAttributes)
{
    struct enum_metafile_data data;
    ENHMETAHEADER3 header;
    GpStatus stat;
    GpMetafile *real_metafile = (GpMetafile*)metafile; /* whoever made this const was joking */
    GraphicsContainer state;
    GpPath *dst_path;
    RECT dst_bounds;
    int level = 0;

    TRACE("(%p,%p,%p,%i,%p,%i,%p,%p,%p)\n", graphics, metafile,
        destPoints, count, srcRect, srcUnit, callback, callbackData,
        imageAttributes);

    if (!graphics || !metafile || !destPoints || count != 3 || !srcRect)
        return InvalidParameter;

    if (!metafile->hemf)
        return InvalidParameter;

    if (metafile->playback_graphics)
        return ObjectBusy;

    if (GetEnhMetaFileHeader(metafile->hemf, sizeof(header), (ENHMETAHEADER *)&header) && !header_fits(&header))
        return GenericError;

    TRACE("%s %i -> %s %s %s\n", debugstr_rectf(srcRect), srcUnit,
        debugstr_pointf(&destPoints[0]), debugstr_pointf(&destPoints[1]),
        debugstr_pointf(&destPoints[2]));

    data.callback = callback;
    data.callback_data = callbackData;
    data.damaged = FALSE;
    data.metafile = real_metafile;

    real_metafile->playback_graphics = graphics;
    real_metafile->playback_dc = NULL;
    real_metafile->state_known = FALSE;
    real_metafile->saved_levels = 0;
    real_metafile->src_rect = *srcRect;

    memcpy(real_metafile->playback_points, destPoints, sizeof(PointF) * 3);
    stat = GdipTransformPoints(graphics, CoordinateSpaceDevice, CoordinateSpaceWorld, real_metafile->playback_points, 3);

    if (stat == Ok)
        stat = GdipBeginContainer2(graphics, &state);

    if (stat == Ok)
    {
        stat = GdipSetPageScale(graphics, 1.0);

        if (stat == Ok)
            stat = GdipSetPageUnit(graphics, UnitPixel);

        if (stat == Ok)
            stat = GdipResetWorldTransform(graphics);

        if (stat == Ok)
            stat = GdipCreateRegion(&real_metafile->base_clip);

        if (stat == Ok)
            stat = GdipGetClip(graphics, real_metafile->base_clip);

        if (stat == Ok)
            stat = GdipCreateRegion(&real_metafile->clip);

        if (stat == Ok)
            stat = GdipCreatePath(FillModeAlternate, &dst_path);

        if (stat == Ok)
        {
            GpPointF clip_points[4];

            clip_points[0] = real_metafile->playback_points[0];
            clip_points[1] = real_metafile->playback_points[1];
            clip_points[2].X = real_metafile->playback_points[1].X + real_metafile->playback_points[2].X
                - real_metafile->playback_points[0].X;
            clip_points[2].Y = real_metafile->playback_points[1].Y + real_metafile->playback_points[2].Y
                - real_metafile->playback_points[0].Y;
            clip_points[3] = real_metafile->playback_points[2];

            stat = GdipAddPathPolygon(dst_path, clip_points, 4);

            if (stat == Ok)
                stat = GdipCombineRegionPath(real_metafile->base_clip, dst_path, CombineModeIntersect);

            GdipDeletePath(dst_path);
        }

        if (stat == Ok)
            stat = GdipCreateMatrix(&real_metafile->world_transform);

        if (stat == Ok)
        {
            real_metafile->page_unit = UnitDisplay;
            real_metafile->page_scale = 1.0;
            stat = METAFILE_PlaybackUpdateWorldTransform(real_metafile);
        }

        if (stat == Ok)
        {
            stat = METAFILE_PlaybackUpdateClip(real_metafile);
        }

        if (stat == Ok)
        {
            /* KernelEx-NG (build NEXT): whatever the records leave behind, the program finds its DC as it was */
            if (graphics->hdc)
                level = SaveDC(graphics->hdc);
            stat = METAFILE_PlaybackGetDC(real_metafile);

            /* KernelEx-NG (build NEXT): GDI maps the whole frame, whose last pixel belongs to it, to this rectangle: where the
             * frame lies when srcRect covers the destination. It was the destination itself, so a cropped picture was drawn whole. */
            if (srcRect->Width && srcRect->Height)
            {
                const GpPointF *pt = real_metafile->playback_points;
                REAL sx = (pt[1].X - pt[0].X) / srcRect->Width, sy = (pt[2].Y - pt[0].Y) / srcRect->Height;
                REAL x = pt[0].X + (metafile->bounds.X - srcRect->X) * sx, y = pt[0].Y + (metafile->bounds.Y - srcRect->Y) * sy;

                dst_bounds.left = ceilf(x - 0.1);
                dst_bounds.top = ceilf(y - 0.1);
                dst_bounds.right = ceilf(x + metafile->bounds.Width * sx - 0.1) - 1.0;
                dst_bounds.bottom = ceilf(y + metafile->bounds.Height * sy - 0.1) - 1.0;
            }
            else
                SetRectEmpty(&dst_bounds);
        }

        if (stat == Ok)
        {
            data.left = GetEnhMetaFileBits(metafile->hemf, 0, NULL);
            EnumEnhMetaFile(real_metafile->playback_dc, metafile->hemf, enum_metafile_proc,
                &data, &dst_bounds);
        }

        METAFILE_PlaybackReleaseDC(real_metafile);
        if (level)
            RestoreDC(graphics->hdc, level);

        GdipDeleteMatrix(real_metafile->world_transform);
        real_metafile->world_transform = NULL;

        GdipDeleteRegion(real_metafile->base_clip);
        real_metafile->base_clip = NULL;

        GdipDeleteRegion(real_metafile->clip);
        real_metafile->clip = NULL;

        while (list_head(&real_metafile->containers))
        {
            container* cont = LIST_ENTRY(list_head(&real_metafile->containers), container, entry);
            list_remove(&cont->entry);
            GdipDeleteRegion(cont->clip);
            free(cont);
        }

        GdipEndContainer(graphics, state);
    }

    real_metafile->playback_graphics = NULL;

    return stat == Ok && data.damaged ? GenericError : stat;
}

GpStatus WINGDIPAPI GdipEnumerateMetafileSrcRectDestRect( GpGraphics *graphics,
        GDIPCONST GpMetafile *metafile, GDIPCONST GpRectF *dest,
        GDIPCONST GpRectF *src, Unit srcUnit, EnumerateMetafileProc callback,
        VOID *cb_data, GDIPCONST GpImageAttributes *attrs)
{
    GpPointF points[3];

    if (!graphics || !metafile || !dest) return InvalidParameter;

    points[0].X = points[2].X = dest->X;
    points[0].Y = points[1].Y = dest->Y;
    points[1].X = dest->X + dest->Width;
    points[2].Y = dest->Y + dest->Height;

    return GdipEnumerateMetafileSrcRectDestPoints(graphics, metafile, points, 3,
        src, srcUnit, callback, cb_data, attrs);
}
GpStatus WINGDIPAPI GdipEnumerateMetafileSrcRectDestRectI( GpGraphics * graphics,
	GDIPCONST GpMetafile *metafile, GDIPCONST Rect *destRect,
	GDIPCONST Rect *srcRect, Unit srcUnit, EnumerateMetafileProc callback,
	VOID *cb_data, GDIPCONST GpImageAttributes *attrs )
{
    GpRectF destRectF, srcRectF;

    destRectF.X = destRect->X;
    destRectF.Y = destRect->Y;
    destRectF.Width = destRect->Width;
    destRectF.Height = destRect->Height;

    srcRectF.X = srcRect->X;
    srcRectF.Y = srcRect->Y;
    srcRectF.Width = srcRect->Width;
    srcRectF.Height = srcRect->Height;

    return GdipEnumerateMetafileSrcRectDestRect( graphics, metafile, &destRectF, &srcRectF, srcUnit, callback, cb_data, attrs);
}

GpStatus WINGDIPAPI GdipEnumerateMetafileDestRect(GpGraphics *graphics,
    GDIPCONST GpMetafile *metafile, GDIPCONST GpRectF *dest,
    EnumerateMetafileProc callback, VOID *cb_data, GDIPCONST GpImageAttributes *attrs)
{
    GpPointF points[3];

    if (!graphics || !metafile || !dest) return InvalidParameter;

    points[0].X = points[2].X = dest->X;
    points[0].Y = points[1].Y = dest->Y;
    points[1].X = dest->X + dest->Width;
    points[2].Y = dest->Y + dest->Height;

    return GdipEnumerateMetafileSrcRectDestPoints(graphics, metafile, points, 3,
        &metafile->bounds, metafile->unit, callback, cb_data, attrs);
}

GpStatus WINGDIPAPI GdipEnumerateMetafileDestRectI(GpGraphics *graphics,
    GDIPCONST GpMetafile *metafile, GDIPCONST GpRect *dest,
    EnumerateMetafileProc callback, VOID *cb_data, GDIPCONST GpImageAttributes *attrs)
{
    GpRectF destf;

    if (!graphics || !metafile || !dest) return InvalidParameter;

    destf.X = dest->X;
    destf.Y = dest->Y;
    destf.Width = dest->Width;
    destf.Height = dest->Height;

    return GdipEnumerateMetafileDestRect(graphics, metafile, &destf, callback, cb_data, attrs);
}

GpStatus WINGDIPAPI GdipEnumerateMetafileDestPoint(GpGraphics *graphics,
    GDIPCONST GpMetafile *metafile, GDIPCONST GpPointF *dest,
    EnumerateMetafileProc callback, VOID *cb_data, GDIPCONST GpImageAttributes *attrs)
{
    GpRectF destf;

    if (!graphics || !metafile || !dest) return InvalidParameter;

    destf.X = dest->X;
    destf.Y = dest->Y;
    destf.Width = units_to_pixels(metafile->bounds.Width, metafile->unit,
                                  metafile->image.xres, metafile->printer_display);
    destf.Height = units_to_pixels(metafile->bounds.Height, metafile->unit,
                                   metafile->image.yres, metafile->printer_display);

    return GdipEnumerateMetafileDestRect(graphics, metafile, &destf, callback, cb_data, attrs);
}

GpStatus WINGDIPAPI GdipEnumerateMetafileDestPointI(GpGraphics *graphics,
    GDIPCONST GpMetafile *metafile, GDIPCONST GpPoint *dest,
    EnumerateMetafileProc callback, VOID *cb_data, GDIPCONST GpImageAttributes *attrs)
{
    GpPointF ptf;

    if (!graphics || !metafile || !dest) return InvalidParameter;

    ptf.X = dest->X;
    ptf.Y = dest->Y;

    return GdipEnumerateMetafileDestPoint(graphics, metafile, &ptf, callback, cb_data, attrs);
}

GpStatus WINGDIPAPI GdipGetMetafileHeaderFromMetafile(GpMetafile * metafile,
    MetafileHeader * header)
{
    GpStatus status;

    TRACE("(%p, %p)\n", metafile, header);

    if(!metafile || !header)
        return InvalidParameter;

    if (metafile->hemf)
    {
        status = GdipGetMetafileHeaderFromEmf(metafile->hemf, header);
        if (status != Ok) return status;
    }
    else
    {
        memset(header, 0, sizeof(*header));
        header->Version = VERSION_MAGIC2;
    }

    header->Type = metafile->metafile_type;
    header->DpiX = metafile->image.xres;
    header->DpiY = metafile->image.yres;
    header->Width = gdip_round(metafile->bounds.Width);
    header->Height = gdip_round(metafile->bounds.Height);

    return Ok;
}

static int CALLBACK get_emfplus_header_proc(HDC hDC, HANDLETABLE *lpHTable, const ENHMETARECORD *lpEMFR,
    int nObj, LPARAM lpData)
{
    EmfPlusHeader *dst_header = (EmfPlusHeader*)lpData;

    if (lpEMFR->iType == EMR_GDICOMMENT)
    {
        const EMRGDICOMMENT *comment = (const EMRGDICOMMENT*)lpEMFR;

        if (comment->emr.nSize >= FIELD_OFFSET(EMRGDICOMMENT, Data) + 4 + sizeof(EmfPlusHeader) &&
                comment->cbData >= 4 && memcmp(comment->Data, "EMF+", 4) == 0)
        {
            const EmfPlusRecordHeader *header = (const EmfPlusRecordHeader*)&comment->Data[4];

            if (4 + sizeof(EmfPlusHeader) <= comment->cbData &&
                header->Type == EmfPlusRecordTypeHeader)
            {
                memcpy(dst_header, header, sizeof(*dst_header));
            }
        }
    }
    else if (lpEMFR->iType == EMR_HEADER)
        return TRUE;

    return FALSE;
}

/* KernelEx-NG (build NEXT): Windows 98 loses 263 MB each time it plays a file whose header claims to be longer than the file.
 * Microsoft's GDI+ loads such a file and refuses to draw it, too. */
static BOOL header_fits(const ENHMETAHEADER3 *header)
{
    return header->nSize >= sizeof(*header) && header->nSize <= header->nBytes;
}

GpStatus WINGDIPAPI GdipGetMetafileHeaderFromEmf(HENHMETAFILE hemf,
    MetafileHeader *header)
{
    ENHMETAHEADER3 emfheader;
    EmfPlusHeader emfplusheader;
    MetafileType metafile_type;

    TRACE("(%p,%p)\n", hemf, header);

    if(!hemf || !header)
        return InvalidParameter;

    if (GetEnhMetaFileHeader(hemf, sizeof(emfheader), (ENHMETAHEADER*)&emfheader) == 0)
        return GenericError;


    emfplusheader.Header.Type = 0;

    if (header_fits(&emfheader))
        EnumEnhMetaFile(NULL, hemf, get_emfplus_header_proc, &emfplusheader, NULL);

    if (emfplusheader.Header.Type == EmfPlusRecordTypeHeader)
    {
        if ((emfplusheader.Header.Flags & 1) == 1)
            metafile_type = MetafileTypeEmfPlusDual;
        else
            metafile_type = MetafileTypeEmfPlusOnly;
    }
    else
        metafile_type = MetafileTypeEmf;

    header->Type = metafile_type;
    header->Size = emfheader.nBytes;
    header->DpiX = (REAL)emfheader.szlDevice.cx * 25.4 / emfheader.szlMillimeters.cx;
    header->DpiY = (REAL)emfheader.szlDevice.cy * 25.4 / emfheader.szlMillimeters.cy;
    header->X = gdip_round((REAL)emfheader.rclFrame.left / 2540.0 * header->DpiX);
    header->Y = gdip_round((REAL)emfheader.rclFrame.top / 2540.0 * header->DpiY);
    /* KernelEx-NG (build NEXT): the frame includes its last pixel (measured, probes/gdipframe.c) */
    header->Width = gdip_round((REAL)(emfheader.rclFrame.right - emfheader.rclFrame.left) / 2540.0 * header->DpiX + 1.0);
    header->Height = gdip_round((REAL)(emfheader.rclFrame.bottom - emfheader.rclFrame.top) / 2540.0 * header->DpiY + 1.0);
    header->EmfHeader = emfheader;

    if (metafile_type == MetafileTypeEmfPlusDual || metafile_type == MetafileTypeEmfPlusOnly)
    {
        header->Version = emfplusheader.Version;
        header->EmfPlusFlags = emfplusheader.EmfPlusFlags;
        header->EmfPlusHeaderSize = emfplusheader.Header.Size;
        header->LogicalDpiX = emfplusheader.LogicalDpiX;
        header->LogicalDpiY = emfplusheader.LogicalDpiY;
    }
    else
    {
        header->Version = emfheader.nVersion;
        header->EmfPlusFlags = 0;
        header->EmfPlusHeaderSize = 0;
        header->LogicalDpiX = 0;
        header->LogicalDpiY = 0;
    }

    return Ok;
}

GpStatus WINGDIPAPI GdipGetMetafileHeaderFromWmf(HMETAFILE hwmf,
    GDIPCONST WmfPlaceableFileHeader *placeable, MetafileHeader *header)
{
    GpStatus status;
    GpMetafile *metafile;

    TRACE("(%p,%p,%p)\n", hwmf, placeable, header);

    status = GdipCreateMetafileFromWmf(hwmf, FALSE, placeable, &metafile);
    if (status == Ok)
    {
        status = GdipGetMetafileHeaderFromMetafile(metafile, header);
        GdipDisposeImage(&metafile->image);
    }
    return status;
}

GpStatus WINGDIPAPI GdipGetMetafileHeaderFromFile(GDIPCONST WCHAR *filename,
    MetafileHeader *header)
{
    GpStatus status;
    GpMetafile *metafile;

    TRACE("(%s,%p)\n", debugstr_w(filename), header);

    if (!filename || !header)
        return InvalidParameter;

    status = GdipCreateMetafileFromFile(filename, &metafile);
    if (status == Ok)
    {
        status = GdipGetMetafileHeaderFromMetafile(metafile, header);
        GdipDisposeImage(&metafile->image);
    }
    return status;
}

GpStatus WINGDIPAPI GdipGetMetafileHeaderFromStream(IStream *stream,
    MetafileHeader *header)
{
    GpStatus status;
    GpMetafile *metafile;

    TRACE("(%p,%p)\n", stream, header);

    if (!stream || !header)
        return InvalidParameter;

    status = GdipCreateMetafileFromStream(stream, &metafile);
    if (status == Ok)
    {
        status = GdipGetMetafileHeaderFromMetafile(metafile, header);
        GdipDisposeImage(&metafile->image);
    }
    return status;
}

GpStatus WINGDIPAPI GdipCreateMetafileFromEmf(HENHMETAFILE hemf, BOOL delete,
    GpMetafile **metafile)
{
    GpStatus stat;
    MetafileHeader header;

    TRACE("(%p,%i,%p)\n", hemf, delete, metafile);

    if(!hemf || !metafile)
        return InvalidParameter;

    stat = GdipGetMetafileHeaderFromEmf(hemf, &header);
    if (stat != Ok)
        return stat;

    *metafile = calloc(1, sizeof(GpMetafile));
    if (!*metafile)
        return OutOfMemory;

    (*metafile)->image.type = ImageTypeMetafile;
    (*metafile)->image.format = ImageFormatEMF;
    (*metafile)->image.frame_count = 1;
    (*metafile)->image.xres = header.DpiX;
    (*metafile)->image.yres = header.DpiY;
    metafile_set_bounds(*metafile, &header);
    (*metafile)->unit = UnitPixel;
    (*metafile)->metafile_type = header.Type;
    (*metafile)->hemf = hemf;
    (*metafile)->preserve_hemf = !delete;
    /* If bit 0 of EmfPlusFlags is set, metafile was recorded with a DC for a video display.
     * If clear, metafile was recorded with a DC for a printer.
     * KernelEx-NG (build NEXT): bit 31 was tested here (the diagram in [MS-EMFPLUS] counts from the left), so every EMF+ picture
     * was drawn at 96/100 of its size. */
    (*metafile)->printer_display = !(header.EmfPlusFlags & 1);
    (*metafile)->logical_dpix = header.LogicalDpiX;
    (*metafile)->logical_dpiy = header.LogicalDpiY;
    list_init(&(*metafile)->containers);

    TRACE("<-- %p\n", *metafile);

    return Ok;
}

/* KernelEx-NG (build NEXT): the window of a placeable WMF is its bounding box until a record says otherwise, as in Microsoft's GDI+ */
static BYTE *wmf_add_window(const BYTE *bits, UINT size, const WmfPlaceableFileHeader *placeable, UINT *new_size)
{
    const WORD rec[14] = { 4, 0, 0x0103, MM_ANISOTROPIC, 5, 0, 0x020b, placeable->BoundingBox.Top, placeable->BoundingBox.Left,
        5, 0, 0x020c, placeable->BoundingBox.Bottom - placeable->BoundingBox.Top, placeable->BoundingBox.Right - placeable->BoundingBox.Left };
    BYTE *ret;
    DWORD words;

    if (size < sizeof(METAHEADER) || !(ret = malloc(size + sizeof(rec)))) return NULL;
    memcpy(ret, bits, sizeof(METAHEADER));
    memcpy(ret + sizeof(METAHEADER), rec, sizeof(rec));
    memcpy(ret + sizeof(METAHEADER) + sizeof(rec), bits + sizeof(METAHEADER), size - sizeof(METAHEADER));
    words = (size + sizeof(rec)) / 2;
    memcpy(ret + FIELD_OFFSET(METAHEADER, mtSize), &words, sizeof(words));
    if (((METAHEADER *)ret)->mtMaxRecord < 5) ((METAHEADER *)ret)->mtMaxRecord = 5;
    *new_size = size + sizeof(rec);
    return ret;
}

GpStatus WINGDIPAPI GdipCreateMetafileFromWmf(HMETAFILE hwmf, BOOL delete,
    GDIPCONST WmfPlaceableFileHeader * placeable, GpMetafile **metafile)
{
    UINT read;
    BYTE *copy, *checked;
    HENHMETAFILE hemf;
    GpStatus retval = Ok;

    TRACE("(%p, %d, %p, %p)\n", hwmf, delete, placeable, metafile);

    if(!hwmf || !metafile)
        return InvalidParameter;

    *metafile = NULL;
    read = GetMetaFileBitsEx(hwmf, 0, NULL);
    if(!read)
        return GenericError;
    copy = malloc(read);
    if (!copy)
        return OutOfMemory;
    GetMetaFileBitsEx(hwmf, read, copy);
    /* KernelEx-NG (build NEXT): only records that Windows 98 can take */
    checked = kx_wmf(copy, read, &read);
    free(copy);
    if (!(copy = checked))
        return OutOfMemory;

    /* KernelEx-NG (build NEXT): with the size of the picture. Without it Windows 98 takes the box of what is drawn for the frame, and
     * a drawing with a margin was stretched over it (probes/wmfframe.c) */
    if (placeable && placeable->Inch > 0 && placeable->BoundingBox.Right > placeable->BoundingBox.Left &&
        placeable->BoundingBox.Bottom > placeable->BoundingBox.Top && (checked = wmf_add_window(copy, read, placeable, &read)))
    {
        METAFILEPICT pict;

        free(copy);
        copy = checked;
        pict.mm = MM_ANISOTROPIC;
        pict.xExt = MulDiv(placeable->BoundingBox.Right - placeable->BoundingBox.Left, 2540, placeable->Inch);
        pict.yExt = MulDiv(placeable->BoundingBox.Bottom - placeable->BoundingBox.Top, 2540, placeable->Inch);
        pict.hMF = NULL;
        hemf = SetWinMetaFileBits(read, copy, NULL, &pict);
    }
    else
        hemf = SetWinMetaFileBits(read, copy, NULL, NULL);
    free(copy);

    /* FIXME: We should store and use hwmf instead of converting to hemf */
    retval = GdipCreateMetafileFromEmf(hemf, TRUE, metafile);

    if (retval == Ok)
    {
        if (placeable)
        {
            (*metafile)->image.xres = (REAL)placeable->Inch;
            (*metafile)->image.yres = (REAL)placeable->Inch;
            /* KernelEx-NG (build NEXT): in units like the size, as Microsoft's; they were divided by the inch */
            (*metafile)->bounds.X = (REAL)placeable->BoundingBox.Left;
            (*metafile)->bounds.Y = (REAL)placeable->BoundingBox.Top;
            (*metafile)->bounds.Width = (REAL)(placeable->BoundingBox.Right -
                                               placeable->BoundingBox.Left);
            (*metafile)->bounds.Height = (REAL)(placeable->BoundingBox.Bottom -
                                                placeable->BoundingBox.Top);
            (*metafile)->metafile_type = MetafileTypeWmfPlaceable;
        }
        else
            (*metafile)->metafile_type = MetafileTypeWmf;
        (*metafile)->image.format = ImageFormatWMF;

        if (delete) DeleteMetaFile(hwmf);
    }
    else
        DeleteEnhMetaFile(hemf);
    return retval;
}

GpStatus WINGDIPAPI GdipCreateMetafileFromWmfFile(GDIPCONST WCHAR *file,
    GDIPCONST WmfPlaceableFileHeader * placeable, GpMetafile **metafile)
{
    HMETAFILE hmf;
    HENHMETAFILE emf;

    TRACE("(%s, %p, %p)\n", debugstr_w(file), placeable, metafile);

    hmf = GetMetaFileW(file);
    if(hmf)
        return GdipCreateMetafileFromWmf(hmf, TRUE, placeable, metafile);

    emf = GetEnhMetaFileW(file);
    if(emf)
        return GdipCreateMetafileFromEmf(emf, TRUE, metafile);

    return GenericError;
}

GpStatus WINGDIPAPI GdipCreateMetafileFromFile(GDIPCONST WCHAR *file,
    GpMetafile **metafile)
{
    GpStatus status;
    IStream *stream;

    TRACE("(%p, %p)\n", file, metafile);

    if (!file || !metafile) return InvalidParameter;

    *metafile = NULL;

    status = GdipCreateStreamOnFile(file, GENERIC_READ, &stream);
    if (status == Ok)
    {
        status = GdipCreateMetafileFromStream(stream, metafile);
        IStream_Release(stream);
    }
    return status;
}

GpStatus WINGDIPAPI GdipCreateMetafileFromStream(IStream *stream,
    GpMetafile **metafile)
{
    GpStatus stat;

    TRACE("%p %p\n", stream, metafile);

    stat = GdipLoadImageFromStream(stream, (GpImage **)metafile);
    if (stat != Ok) return stat;

    if ((*metafile)->image.type != ImageTypeMetafile)
    {
        GdipDisposeImage(&(*metafile)->image);
        *metafile = NULL;
        return GenericError;
    }

    return Ok;
}

GpStatus WINGDIPAPI GdipGetMetafileDownLevelRasterizationLimit(GDIPCONST GpMetafile *metafile,
    UINT *limitDpi)
{
    TRACE("(%p,%p)\n", metafile, limitDpi);

    if (!metafile || !limitDpi)
        return InvalidParameter;

    if (!metafile->record_dc)
        return WrongState;

    *limitDpi = metafile->limit_dpi;

    return Ok;
}

GpStatus WINGDIPAPI GdipSetMetafileDownLevelRasterizationLimit(GpMetafile *metafile,
    UINT limitDpi)
{
    TRACE("(%p,%u)\n", metafile, limitDpi);

    if (limitDpi == 0)
        limitDpi = 96;

    if (!metafile || limitDpi < 10)
        return InvalidParameter;

    if (!metafile->record_dc)
        return WrongState;

    metafile->limit_dpi = limitDpi;

    return Ok;
}

GpStatus WINGDIPAPI GdipConvertToEmfPlus(const GpGraphics* ref,
    GpMetafile* metafile, BOOL* succ, EmfType emfType,
    const WCHAR* description, GpMetafile** out_metafile)
{
    static int calls;

    TRACE("(%p,%p,%p,%u,%s,%p)\n", ref, metafile, succ, emfType,
        debugstr_w(description), out_metafile);

    if(!ref || !metafile || !out_metafile || emfType < EmfTypeEmfOnly || emfType > EmfTypeEmfPlusDual)
        return InvalidParameter;

    if(succ)
        *succ = FALSE;
    *out_metafile = NULL;

    if(!(calls++))
        FIXME("not implemented\n");

    return NotImplemented;
}

/* GDI puts the whole EMF into comments of the WMF, always */
static UINT wmf_drop_emf(BYTE *bits, UINT size)
{
    METAHEADER *header = (METAHEADER *)bits;
    UINT from = sizeof(*header), to = from, most = 0;

    if (size < from || (header->mtHeaderSize * 2u) != from)
        return size;
    while (from + 6 <= size)
    {
        const METARECORD *rec = (const METARECORD *)(bits + from);
        UINT len = rec->rdSize * 2;

        if (rec->rdSize < 3 || rec->rdSize > (size - from) / 2)
            break;
        if (rec->rdFunction != META_ESCAPE || rec->rdSize < 7 || rec->rdParm[0] != MFCOMMENT ||
            memcmp(&rec->rdParm[2], "WMFC", 4))
        {
            most = max(most, rec->rdSize);
            memmove(bits + to, rec, len);
            to += len;
        }
        from += len;
    }
    header->mtSize = to / 2;
    header->mtMaxRecord = most;
    return to;
}

struct wmf_scan
{
    BOOL plus, gdi;     /* EMF+ records; drawing by GDI that is there for programs without EMF+ */
    BOOL dc;            /* after EMF+'s GetDC: this drawing belongs to the EMF+ part */
};

static int CALLBACK wmf_scan_proc(HDC hdc, HANDLETABLE *table, const ENHMETARECORD *rec, int count, LPARAM param)
{
    struct wmf_scan *scan = (struct wmf_scan *)param;

    if (rec->iType == EMR_GDICOMMENT && rec->nSize >= 16 && rec->dParm[0] >= 4 && rec->dParm[1] == 0x2b464d45)
    {
        const BYTE *data = (const BYTE *)&rec->dParm[2];
        UINT left = min(rec->nSize - 16, rec->dParm[0] - 4);

        while (left >= sizeof(EmfPlusRecordHeader))
        {
            const EmfPlusRecordHeader *plus = (const EmfPlusRecordHeader *)data;

            scan->plus = TRUE;
            scan->dc = plus->Type == EmfPlusRecordTypeGetDC;
            if (plus->Size < sizeof(*plus) || plus->Size > left)
                break;
            data += plus->Size;
            left -= plus->Size;
        }
    }
    else if (scan->dc)
        return TRUE;
    else if ((rec->iType >= EMR_POLYBEZIER && rec->iType <= EMR_POLYPOLYGON) || rec->iType == EMR_SETPIXELV ||
             (rec->iType >= EMR_ANGLEARC && rec->iType <= EMR_PIE) || (rec->iType >= EMR_LINETO && rec->iType <= EMR_ARCTO) ||
             rec->iType == EMR_POLYDRAW || (rec->iType >= EMR_FILLPATH && rec->iType <= EMR_STROKEPATH) ||
             (rec->iType >= EMR_FILLRGN && rec->iType <= EMR_POLYTEXTOUTW) || rec->iType >= 108 /* EMR_SMALLTEXTOUT */)
        scan->gdi = TRUE;
    return rec->nSize >= 8;
}

/* A drawing with gradients, see-through colours or pictures: GDI's records have no place for them, so all of it becomes one picture.
 * It has up to twice the pixels of the screen in each direction, so that it stays usable when it is enlarged or printed. */
static BYTE *metafile_as_picture(GpMetafile *metafile, const GpRectF *bounds, INT map_mode, UINT *size)
{
    INT w = ceilf(bounds->Width) - 1, h = ceilf(bounds->Height) - 1, pw, ph, y;
    BYTE *result = NULL;
    GpGraphics *graphics;
    GpBitmap *bitmap;
    BitmapData data;
    GpStatus stat;
    REAL scale;

    if (w <= 0 || h <= 0 || w > 32000 || h > 32000)
        return NULL;
    scale = sqrtf(1500000.0f / ((REAL)w * h));
    scale = scale > 2.0f ? 2.0f : scale < 1.0f && (REAL)w * h <= 4000000.0f ? 1.0f : scale;
    /* Windows 98 draws no picture whose rows or numbers do not fit in 15 bits, and one of 48000 bytes a row ended the program */
    scale = min(scale, 10000.0f / max(w, h));
    pw = max(1, gdip_round(w * scale));
    ph = max(1, gdip_round(h * scale));
    if (GdipCreateBitmapFromScan0(pw, ph, 0, PixelFormat24bppRGB, NULL, &bitmap) != Ok)
        return NULL;
    stat = GdipGetImageGraphicsContext(&bitmap->image, &graphics);
    if (stat == Ok)
    {
        GdipGraphicsClear(graphics, 0xffffffff);
        stat = GdipDrawImageRect(graphics, &metafile->image, 0, 0, pw, ph);
        GdipDeleteGraphics(graphics);
    }
    if (stat == Ok && GdipBitmapLockBits(bitmap, NULL, ImageLockModeRead, PixelFormat24bppRGB, &data) == Ok)
    {
        /* Written here record by record: Windows 98's GetWinMetaFileBits puts 260 bytes that belong to nothing before the pixels
         * of a picture with 24 bits, which moves it and exchanges its colors. */
        const UINT stride = (pw * 3 + 3) & ~3, picture = 28 + sizeof(BITMAPINFOHEADER) + stride * ph;
        const UINT total = sizeof(METAHEADER) + 8 + 10 + 10 + 8 + picture + 6;

        if ((result = malloc(total)))
        {
            METAHEADER *head = (METAHEADER *)result;
            WORD *rec = (WORD *)(result + sizeof(*head));
            BITMAPINFOHEADER bi;

            memset(head, 0, sizeof(*head));
            head->mtType = 1;
            head->mtHeaderSize = sizeof(*head) / 2;
            head->mtVersion = 0x300;
            head->mtSize = total / 2;
            head->mtMaxRecord = picture / 2;

            rec[0] = 4; rec[1] = 0; rec[2] = META_SETMAPMODE; rec[3] = map_mode; rec += 4;
            rec[0] = 5; rec[1] = 0; rec[2] = META_SETWINDOWORG; rec[3] = rec[4] = 0; rec += 5;
            rec[0] = 5; rec[1] = 0; rec[2] = META_SETWINDOWEXT; rec[3] = h; rec[4] = w; rec += 5;
            rec[0] = 4; rec[1] = 0; rec[2] = META_SETSTRETCHBLTMODE; rec[3] = COLORONCOLOR; rec += 4;
            rec[0] = LOWORD(picture / 2); rec[1] = HIWORD(picture / 2); rec[2] = META_STRETCHDIB;
            rec[3] = LOWORD(SRCCOPY); rec[4] = HIWORD(SRCCOPY); rec[5] = DIB_RGB_COLORS;
            rec[6] = ph; rec[7] = pw; rec[8] = rec[9] = 0;      /* source: height, width, y, x; then the destination */
            rec[10] = h; rec[11] = w; rec[12] = rec[13] = 0; rec += 14;

            memset(&bi, 0, sizeof(bi));
            bi.biSize = sizeof(bi);
            bi.biWidth = pw;
            bi.biHeight = ph;
            bi.biPlanes = 1;
            bi.biBitCount = 24;
            bi.biSizeImage = stride * ph;
            memcpy(rec, &bi, sizeof(bi)); rec += sizeof(bi) / 2;
            for (y = ph - 1; y >= 0; y--, rec += stride / 2)
            {
                memset((BYTE *)rec + stride - 4, 0, 4);
                memcpy(rec, (const BYTE *)data.Scan0 + y * data.Stride, pw * 3);
            }
            rec[0] = 3; rec[1] = 0; rec[2] = 0;
            *size = total;
        }
        GdipBitmapUnlockBits(bitmap, &data);
    }
    GdipDisposeImage(&bitmap->image);
    return result;
}

/* the drawing of a file that has it only as EMF+ records, as records of GDI; or a WMF with a picture of it */
static HENHMETAFILE metafile_as_gdi(HENHMETAFILE hemf, const MetafileHeader *header, INT map_mode, BYTE **picture, UINT *size)
{
    HENHMETAFILE result = NULL;
    GpMetafile *metafile;
    GpGraphics *graphics;
    GpRectF bounds = { 0 };
    GpStatus stat;
    GpUnit unit;
    RECT frame;
    HDC ref, hdc;

    memcpy(&frame, &header->EmfHeader.rclFrame, sizeof(frame));
    if (GdipCreateMetafileFromEmf(hemf, FALSE, &metafile) != Ok)
        return NULL;
    ref = GetDC(NULL);
    if ((hdc = CreateEnhMetaFileW(ref, NULL, &frame, NULL)))
    {
        stat = GdipCreateFromHDC(hdc, &graphics);
        if (stat == Ok)
        {
            graphics->pens_as_shapes = TRUE;
            GdipSetPageUnit(graphics, UnitPixel);
            GdipGetImageBounds(&metafile->image, &bounds, &unit);
            stat = GdipDrawImageRect(graphics, &metafile->image, bounds.X, bounds.Y, bounds.Width, bounds.Height);
            GdipDeleteGraphics(graphics);
        }
        result = CloseEnhMetaFile(hdc);
        if (stat != Ok && result)
        {
            DeleteEnhMetaFile(result);
            result = NULL;
        }
        if (metafile->beyond_gdi && (map_mode == MM_ISOTROPIC || map_mode == MM_ANISOTROPIC))
            *picture = metafile_as_picture(metafile, &bounds, map_mode, size);
    }
    ReleaseDC(NULL, ref);
    GdipDisposeImage(&metafile->image);
    return result;
}

/* KernelEx-NG (build NEXT): PowerPoint 2010 writes WMF files with it; it was not implemented and there was no file. Sizes, results
 * and the placeable header are as measured with Microsoft's GDI+ (probes/gdipwmf.c). That one turns a file with EMF+ records only
 * into an empty WMF; here its drawing is kept, because the "dual" files of this DLL have no records of GDI. */
UINT WINGDIPAPI GdipEmfToWmfBits(HENHMETAFILE hemf, UINT cbData16,
    LPBYTE pData16, INT iMapMode, INT eFlags)
{
    struct wmf_scan scan = { FALSE, FALSE, FALSE };
    HENHMETAFILE gdi = NULL;
    BYTE *bits = NULL;
    MetafileHeader header;
    UINT size = 0, extra = eFlags & 2 /* EmfToWmfBitsFlagsIncludePlaceable */ ? 22 : 0;
    HDC hdc;

    TRACE("(%p, %d, %p, %d, %d)\n", hemf, cbData16, pData16, iMapMode, eFlags);

    if (!hemf || GdipGetMetafileHeaderFromEmf(hemf, &header) != Ok)
        return 0;

    EnumEnhMetaFile(NULL, hemf, (ENHMFENUMPROC)wmf_scan_proc, &scan, NULL);
    if (header.Type == MetafileTypeEmfPlusOnly || (scan.plus && !scan.gdi))
        gdi = metafile_as_gdi(hemf, &header, iMapMode, &bits, &size);

    hdc = GetDC(NULL);
    if (!bits)
    {
        size = GetWinMetaFileBits(gdi ? gdi : hemf, 0, NULL, iMapMode, hdc);
        if (size && (bits = malloc(size)))
            size = GetWinMetaFileBits(gdi ? gdi : hemf, size, bits, iMapMode, hdc);
        if (!bits)
            size = 0;
        if (size && !(eFlags & 1 /* EmfToWmfBitsFlagsEmbedEmf */))
            size = wmf_drop_emf(bits, size);
    }
    if (size && pData16 && cbData16 >= size + extra)
    {
        memcpy(pData16 + extra, bits, size);
        if (extra)
        {
            const RECTL *frame = &header.EmfHeader.rclFrame;
            WORD *w = (WORD *)pData16;
            int i;

            w[0] = 0xcdd7;
            w[1] = 0x9ac6;
            w[2] = 0;
            w[3] = (SHORT)(frame->left * 48 / 2540);
            w[4] = (SHORT)(frame->top * 48 / 2540);
            w[5] = (SHORT)(frame->right * 48 / 2540);
            w[6] = (SHORT)(frame->bottom * 48 / 2540);
            w[7] = 48;
            w[8] = w[9] = w[10] = 0;
            for (i = 0; i < 10; i++)
                w[10] ^= w[i];
        }
    }
    ReleaseDC(NULL, hdc);
    free(bits);
    if (gdi)
        DeleteEnhMetaFile(gdi);
    return size ? size + extra : 0;
}

GpStatus WINGDIPAPI GdipRecordMetafileFileName(GDIPCONST WCHAR* fileName,
                            HDC hdc, EmfType type, GDIPCONST GpRectF *pFrameRect,
                            MetafileFrameUnit frameUnit, GDIPCONST WCHAR *desc,
                            GpMetafile **metafile)
{
    HDC record_dc;
    REAL dpix, dpiy;
    REAL framerect_factor_x, framerect_factor_y;
    RECT rc, *lprc;
    GpStatus stat;

    TRACE("%s %p %d %s %d %s %p\n", debugstr_w(fileName), hdc, type, debugstr_rectf(pFrameRect),
                                 frameUnit, debugstr_w(desc), metafile);

    if (!hdc || type < EmfTypeEmfOnly || type > EmfTypeEmfPlusDual || !metafile)
        return InvalidParameter;

    dpix = (REAL)GetDeviceCaps(hdc, HORZRES) / GetDeviceCaps(hdc, HORZSIZE) * 25.4;
    dpiy = (REAL)GetDeviceCaps(hdc, VERTRES) / GetDeviceCaps(hdc, VERTSIZE) * 25.4;

    if (pFrameRect)
    {
        switch (frameUnit)
        {
        case MetafileFrameUnitPixel:
            framerect_factor_x = 2540.0 / dpix;
            framerect_factor_y = 2540.0 / dpiy;
            break;
        case MetafileFrameUnitPoint:
            framerect_factor_x = framerect_factor_y = 2540.0 / 72.0;
            break;
        case MetafileFrameUnitInch:
            framerect_factor_x = framerect_factor_y = 2540.0;
            break;
        case MetafileFrameUnitDocument:
            framerect_factor_x = framerect_factor_y = 2540.0 / 300.0;
            break;
        case MetafileFrameUnitMillimeter:
            framerect_factor_x = framerect_factor_y = 100.0;
            break;
        case MetafileFrameUnitGdi:
            framerect_factor_x = framerect_factor_y = 1.0;
            break;
        default:
            return InvalidParameter;
        }

        /* KernelEx-NG (build NEXT): rounded, and the frame's last pixel belongs to it, except in GDI's own unit (measured,
         * probes/gdipframe.c) */
        rc.left = gdip_round(framerect_factor_x * pFrameRect->X);
        rc.top = gdip_round(framerect_factor_y * pFrameRect->Y);
        rc.right = gdip_round(framerect_factor_x * (pFrameRect->X + pFrameRect->Width) -
            (frameUnit == MetafileFrameUnitGdi ? 0.0 : 2540.0 / dpix));
        rc.bottom = gdip_round(framerect_factor_y * (pFrameRect->Y + pFrameRect->Height) -
            (frameUnit == MetafileFrameUnitGdi ? 0.0 : 2540.0 / dpiy));

        lprc = &rc;
    }
    else
        lprc = NULL;

    record_dc = CreateEnhMetaFileW(hdc, fileName, lprc, desc);

    if (!record_dc)
        return GenericError;

    *metafile = calloc(1, sizeof(GpMetafile));
    if(!*metafile)
    {
        DeleteEnhMetaFile(CloseEnhMetaFile(record_dc));
        return OutOfMemory;
    }

    (*metafile)->image.type = ImageTypeMetafile;
    (*metafile)->image.flags   = ImageFlagsNone;
    (*metafile)->image.palette = NULL;
    (*metafile)->image.xres = dpix;
    (*metafile)->image.yres = dpiy;
    (*metafile)->bounds.X = (*metafile)->bounds.Y = 0.0;
    (*metafile)->bounds.Width = (*metafile)->bounds.Height = 1.0;
    (*metafile)->unit = UnitPixel;
    (*metafile)->metafile_type = (MetafileType)type;
    (*metafile)->record_dc = record_dc;
    (*metafile)->comment_data = NULL;
    (*metafile)->comment_data_size = 0;
    (*metafile)->comment_data_length = 0;
    (*metafile)->limit_dpi = 96;
    (*metafile)->hemf = NULL;
    (*metafile)->printer_display = (GetDeviceCaps(record_dc, TECHNOLOGY) == DT_RASPRINTER);
    (*metafile)->logical_dpix = (REAL)GetDeviceCaps(record_dc, LOGPIXELSX);
    (*metafile)->logical_dpiy = (REAL)GetDeviceCaps(record_dc, LOGPIXELSY);
    list_init(&(*metafile)->containers);

    if (!pFrameRect)
    {
        (*metafile)->auto_frame = TRUE;
        (*metafile)->auto_frame_min.X = 0;
        (*metafile)->auto_frame_min.Y = 0;
        (*metafile)->auto_frame_max.X = -1;
        (*metafile)->auto_frame_max.Y = -1;
    }

    stat = METAFILE_WriteHeader(*metafile, hdc);

    if (stat != Ok)
    {
        DeleteEnhMetaFile(CloseEnhMetaFile(record_dc));
        free(*metafile);
        *metafile = NULL;
        return OutOfMemory;
    }

    return stat;
}

GpStatus WINGDIPAPI GdipRecordMetafileFileNameI(GDIPCONST WCHAR* fileName, HDC hdc, EmfType type,
                            GDIPCONST GpRect *pFrameRect, MetafileFrameUnit frameUnit,
                            GDIPCONST WCHAR *desc, GpMetafile **metafile)
{
    FIXME("%s %p %d %p %d %s %p stub!\n", debugstr_w(fileName), hdc, type, pFrameRect,
                                 frameUnit, debugstr_w(desc), metafile);

    return NotImplemented;
}

/*****************************************************************************
 * GdipConvertToEmfPlusToFile [GDIPLUS.@]
 */

GpStatus WINGDIPAPI GdipConvertToEmfPlusToFile(const GpGraphics* refGraphics,
                                               GpMetafile* metafile, BOOL* conversionSuccess,
                                               const WCHAR* filename, EmfType emfType,
                                               const WCHAR* description, GpMetafile** out_metafile)
{
    FIXME("stub: %p, %p, %p, %p, %u, %p, %p\n", refGraphics, metafile, conversionSuccess, filename, emfType, description, out_metafile);
    return NotImplemented;
}

static GpStatus METAFILE_CreateCompressedImageStream(GpImage *image, IStream **stream, DWORD *size)
{
    LARGE_INTEGER zero;
    STATSTG statstg;
    GpStatus stat;
    HRESULT hr;

    *size = 0;

    hr = CreateStreamOnHGlobal(NULL, TRUE, stream);
    if (FAILED(hr)) return hresult_to_status(hr);

    stat = encode_image_png(image, *stream, NULL);
    if (stat != Ok)
    {
        IStream_Release(*stream);
        return stat;
    }

    hr = IStream_Stat(*stream, &statstg, 1);
    if (FAILED(hr))
    {
        IStream_Release(*stream);
        return hresult_to_status(hr);
    }
    *size = statstg.cbSize.u.LowPart;

    zero.QuadPart = 0;
    hr = IStream_Seek(*stream, zero, STREAM_SEEK_SET, NULL);
    if (FAILED(hr))
    {
        IStream_Release(*stream);
        return hresult_to_status(hr);
    }

    return Ok;
}

static GpStatus METAFILE_FillEmfPlusBitmap(EmfPlusBitmap *record, IStream *stream, DWORD size)
{
    HRESULT hr;

    record->Width = 0;
    record->Height = 0;
    record->Stride = 0;
    record->PixelFormat = 0;
    record->Type = BitmapDataTypeCompressed;

    hr = IStream_Read(stream, record->BitmapData, size, NULL);
    if (FAILED(hr)) return hresult_to_status(hr);
    return Ok;
}

/* KernelEx-NG (build NEXT): the lengths of the records lead from the header to EMR_EOF. A damaged metafile inside another one ended the whole PDF
 * export of Office 2010; refused, it costs that picture only. */
static BOOL emf_is_whole(const BYTE *bits, UINT size)
{
    UINT at = 0;

    while (size - at >= sizeof(EMR))
    {
        EMR emr;

        memcpy(&emr, bits + at, sizeof(emr));
        if (emr.nSize < sizeof(EMR) || (emr.nSize & 3) || emr.nSize > size - at || (!at && emr.iType != EMR_HEADER)) return FALSE;
        if (emr.iType == EMR_EOF) return TRUE;
        at += emr.nSize;
    }
    return FALSE;
}

static GpStatus METAFILE_AddImageObject(GpMetafile *metafile, GpImage *image, DWORD *id)
{
    EmfPlusObject *object_record;
    GpStatus stat;
    DWORD size;

    *id = -1;

    if (metafile->metafile_type != MetafileTypeEmfPlusOnly && metafile->metafile_type != MetafileTypeEmfPlusDual)
        return Ok;

    if (image->type == ImageTypeBitmap)
    {
        IStream *stream;
        DWORD aligned_size;

        stat = METAFILE_CreateCompressedImageStream(image, &stream, &size);
        if (stat != Ok) return stat;
        aligned_size = (size + 3) & ~3;

        stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeObject,
                FIELD_OFFSET(EmfPlusObject, ObjectData.image.ImageData.bitmap.BitmapData[aligned_size]),
                (void**)&object_record);
        if (stat != Ok)
        {
            IStream_Release(stream);
            return stat;
        }
        memset(object_record->ObjectData.image.ImageData.bitmap.BitmapData + size, 0, aligned_size - size);

        *id = METAFILE_AddObjectId(metafile);
        object_record->Header.Flags = *id | ObjectTypeImage << 8;
        object_record->ObjectData.image.Version = VERSION_MAGIC2;
        object_record->ObjectData.image.Type = ImageDataTypeBitmap;

        stat = METAFILE_FillEmfPlusBitmap(&object_record->ObjectData.image.ImageData.bitmap, stream, size);
        IStream_Release(stream);
        if (stat != Ok) METAFILE_RemoveLastRecord(metafile, &object_record->Header);
        return stat;
    }
    else if (image->type == ImageTypeMetafile)
    {
        HENHMETAFILE hemf = ((GpMetafile*)image)->hemf;
        EmfPlusMetafile *metafile_record;

        if (!hemf) return InvalidParameter;

        size = GetEnhMetaFileBits(hemf, 0, NULL);
        if (!size) return GenericError;

        stat  = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeObject,
                FIELD_OFFSET(EmfPlusObject, ObjectData.image.ImageData.metafile.MetafileData[size]),
                (void**)&object_record);
        if (stat != Ok) return stat;

        *id = METAFILE_AddObjectId(metafile);
        object_record->Header.Flags = *id | ObjectTypeImage << 8;
        object_record->ObjectData.image.Version = VERSION_MAGIC2;
        object_record->ObjectData.image.Type = ImageDataTypeMetafile;
        metafile_record = &object_record->ObjectData.image.ImageData.metafile;
        /* KernelEx-NG (build NEXT): a WMF has been converted, the data is an EMF */
        metafile_record->Type = ((GpMetafile*)image)->metafile_type;
        if (metafile_record->Type == MetafileTypeWmf || metafile_record->Type == MetafileTypeWmfPlaceable) metafile_record->Type = MetafileTypeEmf;
        metafile_record->MetafileDataSize = size;
        if (GetEnhMetaFileBits(hemf, size, metafile_record->MetafileData) != size || !emf_is_whole(metafile_record->MetafileData, size))
        {
            METAFILE_RemoveLastRecord(metafile, &object_record->Header);
            *id = -1;
            return GenericError;
        }
        return Ok;
    }
    else
    {
        FIXME("not supported image type (%d)\n", image->type);
        return NotImplemented;
    }
}

static GpStatus METAFILE_AddImageAttributesObject(GpMetafile *metafile, const GpImageAttributes *attrs, DWORD *id)
{
    EmfPlusObject *object_record;
    EmfPlusImageAttributes *attrs_record;
    GpStatus stat;

    *id = -1;

    if (metafile->metafile_type != MetafileTypeEmfPlusOnly && metafile->metafile_type != MetafileTypeEmfPlusDual)
        return Ok;

    if (!attrs)
        return Ok;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeObject,
            FIELD_OFFSET(EmfPlusObject, ObjectData.image_attributes) + sizeof(EmfPlusImageAttributes),
            (void**)&object_record);
    if (stat != Ok) return stat;

    *id = METAFILE_AddObjectId(metafile);
    object_record->Header.Flags = *id | (ObjectTypeImageAttributes << 8);
    attrs_record = &object_record->ObjectData.image_attributes;
    attrs_record->Version = VERSION_MAGIC2;
    attrs_record->Reserved1 = 0;
    attrs_record->WrapMode = attrs->wrap;
    attrs_record->ClampColor = attrs->outside_color;
    attrs_record->ObjectClamp = attrs->clamp;
    attrs_record->Reserved2 = 0;
    return Ok;
}

/* KernelEx-NG (build NEXT): a bitmap in a metafile that is recorded as plain EMF: FLTLDR.EXE, Office's picture converter, does it
 * and got nothing. The records are Microsoft's: StretchDIBits, for a picture that is not opaque a mask
 * (OR) and the colors (AND), half-transparent parts as a pattern of points. Not turned or slanted ones. probes/gdiprec.c */
static GpStatus emf_draw_bitmap(GpMetafile *metafile, GpBitmap *bitmap, GDIPCONST GpPointF *points,
    REAL srcx, REAL srcy, REAL srcwidth, REAL srcheight)
{
    static const BYTE order[4][4] = { { 0, 8, 2, 10 }, { 12, 4, 14, 6 }, { 3, 11, 1, 9 }, { 15, 7, 13, 5 } };
    struct { BITMAPINFOHEADER h; DWORD colors[2]; } bi;
    GpGraphics *graphics = metafile->record_graphics;
    HDC hdc = metafile->record_dc;
    BOOL clear = FALSE, infinite = TRUE;
    INT x, y, x0, y0, x1, y1, stride, mstride;
    BYTE *bits, *mask = NULL;
    GpPointF pt[3];
    BitmapData data;
    HRGN hrgn = NULL;
    GpRect area;
    GpStatus stat;

    if (!graphics || !hdc) return InvalidParameter;

    memcpy(pt, points, sizeof(pt));
    gdip_transform_points(graphics, WineCoordinateSpaceGdiDevice, CoordinateSpaceWorld, pt, 3);
    if (fabsf(pt[1].Y - pt[0].Y) > 0.5 || fabsf(pt[2].X - pt[0].X) > 0.5)
    {
        FIXME("turned pictures in plain EMF not supported\n");
        return NotImplemented;
    }

    /* the part of the picture that is there, and its place */
    if (srcwidth < 0) { srcx += srcwidth; srcwidth = -srcwidth; pt[0].X += pt[1].X; pt[1].X = pt[0].X - pt[1].X; pt[0].X -= pt[1].X; }
    if (srcheight < 0) { srcy += srcheight; srcheight = -srcheight; pt[0].Y += pt[2].Y; pt[2].Y = pt[0].Y - pt[2].Y; pt[0].Y -= pt[2].Y; }
    x0 = max(0, gdip_round(srcx)); y0 = max(0, gdip_round(srcy));
    x1 = min((INT)bitmap->width, gdip_round(srcx + srcwidth)); y1 = min((INT)bitmap->height, gdip_round(srcy + srcheight));
    if (x1 <= x0 || y1 <= y0) return Ok;
    area.X = x0; area.Y = y0; area.Width = x1 - x0; area.Height = y1 - y0;
    pt[1].X = (pt[1].X - pt[0].X) / srcwidth; pt[2].Y = (pt[2].Y - pt[0].Y) / srcheight;
    x1 = gdip_round(pt[0].X + (x1 - srcx) * pt[1].X); y1 = gdip_round(pt[0].Y + (y1 - srcy) * pt[2].Y);
    x0 = gdip_round(pt[0].X + (x0 - srcx) * pt[1].X); y0 = gdip_round(pt[0].Y + (y0 - srcy) * pt[2].Y);
    if (x0 == x1 || y0 == y1) return Ok;

    if ((stat = GdipIsInfiniteRegion(graphics->clip, graphics, &infinite)) != Ok) return stat;
    if (!infinite && (stat = GdipGetRegionHRgn(graphics->clip, graphics, &hrgn)) != Ok) return stat;

    stat = GdipBitmapLockBits(bitmap, &area, ImageLockModeRead, PixelFormat32bppARGB, &data);
    if (stat != Ok)
    {
        if (hrgn) DeleteObject(hrgn);
        return stat;
    }
    stride = (area.Width * 3 + 3) & ~3;
    mstride = (area.Width + 31) / 32 * 4;
    bits = calloc(area.Height, stride);
    mask = calloc(area.Height, mstride);
    if (bits && mask)
    {
        for (y = 0; y < area.Height; y++)
        {
            const ARGB *src = (const ARGB *)((const BYTE *)data.Scan0 + y * data.Stride);
            BYTE *dst = bits + (area.Height - 1 - y) * stride, *m = mask + (area.Height - 1 - y) * mstride;

            for (x = 0; x < area.Width; x++)
            {
                ARGB c = src[x];

                if ((c >> 24) * 16 >= order[y & 3][x & 3] * 255 + 128) m[x >> 3] |= 0x80 >> (x & 7);
                else { c = 0xffffff; clear = TRUE; }
                dst[3 * x] = c; dst[3 * x + 1] = c >> 8; dst[3 * x + 2] = c >> 16;
            }
        }
        memset(&bi, 0, sizeof(bi));
        bi.h.biSize = sizeof(bi.h); bi.h.biWidth = area.Width; bi.h.biHeight = area.Height; bi.h.biPlanes = 1;
        bi.colors[1] = 0xffffff;

        SaveDC(hdc);
        if (!infinite) ExtSelectClipRgn(hdc, hrgn, RGN_COPY);
        SetStretchBltMode(hdc, HALFTONE);
        if (clear)
        {
            bi.h.biBitCount = 1;
            StretchDIBits(hdc, x0, y0, x1 - x0, y1 - y0, 0, 0, area.Width, area.Height, mask, (BITMAPINFO *)&bi, DIB_RGB_COLORS, SRCPAINT);
        }
        bi.h.biBitCount = 24;
        if (!StretchDIBits(hdc, x0, y0, x1 - x0, y1 - y0, 0, 0, area.Width, area.Height, bits, (BITMAPINFO *)&bi, DIB_RGB_COLORS, clear ? SRCAND : SRCCOPY))
            stat = GenericError;
        RestoreDC(hdc, -1);
    }
    else
        stat = OutOfMemory;
    free(bits);
    free(mask);
    GdipBitmapUnlockBits(bitmap, &data);
    if (hrgn) DeleteObject(hrgn);
    return stat;
}

GpStatus METAFILE_DrawImagePointsRect(GpMetafile *metafile, GpImage *image,
     GDIPCONST GpPointF *points, INT count, REAL srcx, REAL srcy, REAL srcwidth,
     REAL srcheight, GpUnit srcUnit, GDIPCONST GpImageAttributes* imageAttributes,
     DrawImageAbort callback, VOID *callbackData)
{
    EmfPlusDrawImagePoints *draw_image_record;
    DWORD image_id, attributes_id;
    GpStatus stat;

    if (count != 3) return InvalidParameter;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        if (image->type != ImageTypeBitmap)
        {
            FIXME("metafiles in plain EMF not supported\n");
            return NotImplemented;
        }
    }
    else
        FIXME("semi-stub\n");

    if (!imageAttributes && metafile->metafile_type == MetafileTypeEmf)
    {
        stat = emf_draw_bitmap(metafile, (GpBitmap *)image, points,
            units_to_pixels(srcx, srcUnit, image->xres, metafile->printer_display), units_to_pixels(srcy, srcUnit, image->yres, metafile->printer_display),
            units_to_pixels(srcwidth, srcUnit, image->xres, metafile->printer_display), units_to_pixels(srcheight, srcUnit, image->yres, metafile->printer_display));
        if (stat != Ok) return stat;
        goto drawn;
    }
    else if (!imageAttributes)
    {
        stat = METAFILE_AddImageObject(metafile, image, &image_id);
    }
    else if (image->type == ImageTypeBitmap)
    {
        INT width = ((GpBitmap*)image)->width;
        INT height = ((GpBitmap*)image)->height;
        GpGraphics *graphics;
        GpBitmap *bitmap;

        stat = GdipCreateBitmapFromScan0(width, height,
                0, PixelFormat32bppARGB, NULL, &bitmap);
        if (stat != Ok) return stat;

        stat = GdipGetImageGraphicsContext((GpImage*)bitmap, &graphics);
        if (stat != Ok)
        {
            GdipDisposeImage((GpImage*)bitmap);
            return stat;
        }

        stat = GdipDrawImageRectRectI(graphics, image, 0, 0, width, height,
                0, 0, width, height, UnitPixel, imageAttributes, NULL, NULL);
        GdipDeleteGraphics(graphics);
        if (stat != Ok)
        {
            GdipDisposeImage((GpImage*)bitmap);
            return stat;
        }

        if (metafile->metafile_type == MetafileTypeEmf)
        {
            stat = METAFILE_DrawImagePointsRect(metafile, (GpImage*)bitmap, points, count, srcx, srcy, srcwidth, srcheight,
                srcUnit, NULL, NULL, NULL);
            GdipDisposeImage((GpImage*)bitmap);
            return stat;
        }
        stat = METAFILE_AddImageObject(metafile, (GpImage*)bitmap, &image_id);
        GdipDisposeImage((GpImage*)bitmap);
    }
    else if (metafile->metafile_type != MetafileTypeEmf)
    {
        /* KernelEx-NG (build NEXT): a metafile as the picture. The record keeps the wrap mode and the clamp colour of the attributes; colour
         * changes would need every record of the picture rewritten, it goes in with its own colours. This was refused: Office 2010
         * writes a blue rectangle into the PDF then. */
        INT i;

        for (i = 0; i < ColorAdjustTypeCount; i++)
            if (imageAttributes->colormatrices[i].enabled || imageAttributes->colorkeys[i].enabled ||
                imageAttributes->colorremaptables[i].enabled || imageAttributes->gamma_enabled[i])
                FIXME("colour changes of type %d not kept for a metafile\n", i);
        stat = METAFILE_AddImageObject(metafile, image, &image_id);
    }
    else
    {
        FIXME("imageAttributes not supported (image type %d)\n", image->type);
        return NotImplemented;
    }
    if (stat != Ok) return stat;

    stat = METAFILE_AddImageAttributesObject(metafile, imageAttributes, &attributes_id);
    if (stat != Ok) return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeDrawImagePoints,
        sizeof(EmfPlusDrawImagePoints), (void **)&draw_image_record);
    if (stat != Ok) return stat;

    draw_image_record->Header.Flags = image_id;
    draw_image_record->ImageAttributesID = attributes_id;
    draw_image_record->SrcUnit = UnitPixel;
    draw_image_record->SrcRect.X = units_to_pixels(srcx, srcUnit, metafile->image.xres, metafile->printer_display);
    draw_image_record->SrcRect.Y = units_to_pixels(srcy, srcUnit, metafile->image.yres, metafile->printer_display);
    draw_image_record->SrcRect.Width = units_to_pixels(srcwidth, srcUnit, metafile->image.xres, metafile->printer_display);
    draw_image_record->SrcRect.Height = units_to_pixels(srcheight, srcUnit, metafile->image.yres, metafile->printer_display);
    if (image->type == ImageTypeMetafile && (((GpMetafile*)image)->metafile_type == MetafileTypeWmf || ((GpMetafile*)image)->metafile_type == MetafileTypeWmfPlaceable))
    {
        /* KernelEx-NG (build NEXT): a WMF goes in as the EMF it was converted to, which counts in pixels of the screen:
         * the part of the picture in its measure */
        const GpRectF *b = &((GpMetafile*)image)->bounds;
        MetafileHeader header;

        if (b->Width > 0.0 && b->Height > 0.0 && GdipGetMetafileHeaderFromEmf(((GpMetafile*)image)->hemf, &header) == Ok && header.Width > 0 && header.Height > 0)
        {
            REAL sx = header.Width / b->Width, sy = header.Height / b->Height;

            draw_image_record->SrcRect.X = header.X + (draw_image_record->SrcRect.X - b->X) * sx;
            draw_image_record->SrcRect.Y = header.Y + (draw_image_record->SrcRect.Y - b->Y) * sy;
            draw_image_record->SrcRect.Width *= sx;
            draw_image_record->SrcRect.Height *= sy;
        }
    }
    draw_image_record->count = 3;
    memcpy(draw_image_record->PointData.pointsF, points, 3 * sizeof(*points));
    METAFILE_WriteRecords(metafile);
drawn:
    if (metafile->auto_frame)
    {
        GpPointF corners[4];

        memcpy(corners, points, 3 * sizeof(*points));
        corners[3].X = points[1].X + points[2].X - points[0].X;
        corners[3].Y = points[1].Y + points[2].Y - points[0].Y;
        GdipTransformPoints(metafile->record_graphics, CoordinateSpaceDevice, CoordinateSpaceWorld, corners, 4);
        METAFILE_AdjustFrame(metafile, corners, 4);
    }
    return Ok;
}

GpStatus METAFILE_AddSimpleProperty(GpMetafile *metafile, SHORT prop, SHORT val)
{
    EmfPlusRecordHeader *record;
    GpStatus stat;

    if (metafile->metafile_type != MetafileTypeEmfPlusOnly && metafile->metafile_type != MetafileTypeEmfPlusDual)
        return Ok;

    stat = METAFILE_AllocateRecord(metafile, prop, sizeof(*record), (void**)&record);
    if (stat != Ok) return stat;

    record->Flags = val;

    METAFILE_WriteRecords(metafile);
    return Ok;
}

static GpStatus METAFILE_AddPathObject(GpMetafile *metafile, GpPath *path, DWORD *id)
{
    EmfPlusObject *object_record;
    GpStatus stat;
    DWORD size;

    *id = -1;
    if (metafile->metafile_type != MetafileTypeEmfPlusOnly && metafile->metafile_type != MetafileTypeEmfPlusDual)
        return Ok;

    size = write_path_data(path, NULL);
    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeObject,
            FIELD_OFFSET(EmfPlusObject, ObjectData.path) + size,
            (void**)&object_record);
    if (stat != Ok) return stat;

    *id = METAFILE_AddObjectId(metafile);
    object_record->Header.Flags = *id | ObjectTypePath << 8;
    write_path_data(path, &object_record->ObjectData.path);
    return Ok;
}

static GpStatus METAFILE_AddPenObject(GpMetafile *metafile, GpPen *pen, DWORD *id)
{
    DWORD custom_start_cap_size = 0, custom_start_cap_data_size = 0, custom_start_cap_path_size = 0;
    DWORD custom_end_cap_size = 0, custom_end_cap_data_size = 0, custom_end_cap_path_size = 0;
    DWORD i, data_flags, pen_data_size, brush_size;
    EmfPlusObject *object_record;
    EmfPlusPenData *pen_data;
    GpStatus stat;
    BOOL result;

    *id = -1;
    if (metafile->metafile_type != MetafileTypeEmfPlusOnly && metafile->metafile_type != MetafileTypeEmfPlusDual)
        return Ok;

    data_flags = 0;
    pen_data_size = FIELD_OFFSET(EmfPlusPenData, OptionalData);

    GdipIsMatrixIdentity(&pen->transform, &result);
    if (!result)
    {
        data_flags |= PenDataTransform;
        pen_data_size += sizeof(EmfPlusTransformMatrix);
    }
    if (pen->startcap != LineCapFlat)
    {
        data_flags |= PenDataStartCap;
        pen_data_size += sizeof(DWORD);
    }
    if (pen->endcap != LineCapFlat)
    {
        data_flags |= PenDataEndCap;
        pen_data_size += sizeof(DWORD);
    }
    if (pen->join != LineJoinMiter)
    {
        data_flags |= PenDataJoin;
        pen_data_size += sizeof(DWORD);
    }
    if (pen->miterlimit != 10.0)
    {
        data_flags |= PenDataMiterLimit;
        pen_data_size += sizeof(REAL);
    }
    if (pen->style != GP_DEFAULT_PENSTYLE)
    {
        data_flags |= PenDataLineStyle;
        pen_data_size += sizeof(DWORD);
    }
    if (pen->dashcap != DashCapFlat)
    {
        data_flags |= PenDataDashedLineCap;
        pen_data_size += sizeof(DWORD);
    }
    data_flags |= PenDataDashedLineOffset;
    pen_data_size += sizeof(REAL);
    if (pen->numdashes)
    {
        data_flags |= PenDataDashedLine;
        pen_data_size += sizeof(DWORD) + pen->numdashes*sizeof(REAL);
    }
    if (pen->align != PenAlignmentCenter)
    {
        data_flags |= PenDataNonCenter;
        pen_data_size += sizeof(DWORD);
    }
    /* TODO: Add support for PenDataCompoundLine */
    if (pen->customstart)
    {
        data_flags |= PenDataCustomStartCap;
        METAFILE_PrepareCustomLineCapData(pen->customstart, &custom_start_cap_size,
                                          &custom_start_cap_data_size, &custom_start_cap_path_size);
        pen_data_size += custom_start_cap_size;
    }
    if (pen->customend)
    {
        data_flags |= PenDataCustomEndCap;
        METAFILE_PrepareCustomLineCapData(pen->customend, &custom_end_cap_size,
                                          &custom_end_cap_data_size, &custom_end_cap_path_size);
        pen_data_size += custom_end_cap_size;
    }

    stat = METAFILE_PrepareBrushData(pen->brush, &brush_size);
    if (stat != Ok) return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeObject,
            FIELD_OFFSET(EmfPlusObject, ObjectData.pen.data) + pen_data_size + brush_size,
            (void**)&object_record);
    if (stat != Ok) return stat;

    *id = METAFILE_AddObjectId(metafile);
    object_record->Header.Flags = *id | ObjectTypePen << 8;
    object_record->ObjectData.pen.Version = VERSION_MAGIC2;
    object_record->ObjectData.pen.Type = 0;

    pen_data = (EmfPlusPenData*)object_record->ObjectData.pen.data;
    pen_data->PenDataFlags = data_flags;
    pen_data->PenUnit = pen->unit;
    pen_data->PenWidth = pen->width;

    i = 0;
    if (data_flags & PenDataTransform)
    {
        EmfPlusTransformMatrix *m = (EmfPlusTransformMatrix*)(pen_data->OptionalData + i);
        memcpy(m, &pen->transform, sizeof(*m));
        i += sizeof(EmfPlusTransformMatrix);
    }
    if (data_flags & PenDataStartCap)
    {
        *(DWORD*)(pen_data->OptionalData + i) = pen->startcap;
        i += sizeof(DWORD);
    }
    if (data_flags & PenDataEndCap)
    {
        *(DWORD*)(pen_data->OptionalData + i) = pen->endcap;
        i += sizeof(DWORD);
    }
    if (data_flags & PenDataJoin)
    {
        *(DWORD*)(pen_data->OptionalData + i) = pen->join;
        i += sizeof(DWORD);
    }
    if (data_flags & PenDataMiterLimit)
    {
        *(REAL*)(pen_data->OptionalData + i) = pen->miterlimit;
        i += sizeof(REAL);
    }
    if (data_flags & PenDataLineStyle)
    {
        switch (pen->style & PS_STYLE_MASK)
        {
        case PS_SOLID: *(DWORD*)(pen_data->OptionalData + i) = LineStyleSolid; break;
        case PS_DASH: *(DWORD*)(pen_data->OptionalData + i) = LineStyleDash; break;
        case PS_DOT: *(DWORD*)(pen_data->OptionalData + i) = LineStyleDot; break;
        case PS_DASHDOT: *(DWORD*)(pen_data->OptionalData + i) = LineStyleDashDot; break;
        case PS_DASHDOTDOT: *(DWORD*)(pen_data->OptionalData + i) = LineStyleDashDotDot; break;
        default: *(DWORD*)(pen_data->OptionalData + i) = LineStyleCustom; break;
        }
        i += sizeof(DWORD);
    }
    if (data_flags & PenDataDashedLineCap)
    {
        *(DWORD*)(pen_data->OptionalData + i) = pen->dashcap;
        i += sizeof(DWORD);
    }
    if (data_flags & PenDataDashedLineOffset)
    {
        *(REAL*)(pen_data->OptionalData + i) = pen->offset;
        i += sizeof(REAL);
    }
    if (data_flags & PenDataDashedLine)
    {
        int j;

        *(DWORD*)(pen_data->OptionalData + i) = pen->numdashes;
        i += sizeof(DWORD);

        for (j=0; j<pen->numdashes; j++)
        {
            *(REAL*)(pen_data->OptionalData + i) = pen->dashes[j];
            i += sizeof(REAL);
        }
    }
    if (data_flags & PenDataNonCenter)
    {
        *(REAL*)(pen_data->OptionalData + i) = pen->align;
        i += sizeof(DWORD);
    }
    if (data_flags & PenDataCustomStartCap)
    {
        METAFILE_FillCustomLineCapData(pen->customstart, pen_data->OptionalData + i,
                                       pen->miterlimit, custom_start_cap_data_size,
                                       custom_start_cap_path_size);
        i += custom_start_cap_size;
    }
    if (data_flags & PenDataCustomEndCap)
    {
        METAFILE_FillCustomLineCapData(pen->customend, pen_data->OptionalData + i,
                                       pen->miterlimit, custom_end_cap_data_size,
                                       custom_end_cap_path_size);
        i += custom_end_cap_size;
    }

    METAFILE_FillBrushData(pen->brush,
            (EmfPlusBrush*)(object_record->ObjectData.pen.data + pen_data_size));
    return Ok;
}

GpStatus METAFILE_DrawPath(GpMetafile *metafile, GpPen *pen, GpPath *path)
{
    EmfPlusDrawPath *draw_path_record;
    DWORD path_id;
    DWORD pen_id;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AddPenObject(metafile, pen, &pen_id);
    if (stat != Ok) return stat;

    stat = METAFILE_AddPathObject(metafile, path, &path_id);
    if (stat != Ok) return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeDrawPath,
        sizeof(EmfPlusDrawPath), (void **)&draw_path_record);
    if (stat != Ok) return stat;
    draw_path_record->Header.Type = EmfPlusRecordTypeDrawPath;
    draw_path_record->Header.Flags = path_id;
    draw_path_record->PenId = pen_id;

    METAFILE_WriteRecords(metafile);
    metafile_add_path(metafile, path, pen);
    return Ok;
}

GpStatus METAFILE_DrawEllipse(GpMetafile *metafile, GpPen *pen, GpRectF *rect)
{
    EmfPlusDrawEllipse *record;
    GpStatus stat;
    DWORD pen_id;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AddPenObject(metafile, pen, &pen_id);
    if (stat != Ok) return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeDrawEllipse,
        FIELD_OFFSET(EmfPlusDrawEllipse, RectData) +
        (is_integer_rect(rect) ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)), (void **)&record);
    if (stat != Ok) return stat;
    record->Header.Type = EmfPlusRecordTypeDrawEllipse;
    record->Header.Flags = pen_id;
    if (is_integer_rect(rect))
    {
        record->Header.Flags |= 0x4000;
        record->RectData.rect.X = (SHORT)rect->X;
        record->RectData.rect.Y = (SHORT)rect->Y;
        record->RectData.rect.Width = (SHORT)rect->Width;
        record->RectData.rect.Height = (SHORT)rect->Height;
    }
    else
        memcpy(&record->RectData.rectF, rect, sizeof(*rect));

    METAFILE_WriteRecords(metafile);
    metafile_add_rect(metafile, rect, pen);
    return Ok;
}

GpStatus METAFILE_FillPath(GpMetafile *metafile, GpBrush *brush, GpPath *path)
{
    EmfPlusFillPath *fill_path_record;
    DWORD brush_id = -1, path_id;
    BOOL inline_color;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    inline_color = brush->bt == BrushTypeSolidColor;
    if (!inline_color)
    {
        stat = METAFILE_AddBrushObject(metafile, brush, &brush_id);
        if (stat != Ok) return stat;
    }

    stat = METAFILE_AddPathObject(metafile, path, &path_id);
    if (stat != Ok) return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeFillPath,
            sizeof(EmfPlusFillPath), (void**)&fill_path_record);
    if (stat != Ok) return stat;
    if (inline_color)
    {
        fill_path_record->Header.Flags = 0x8000 | path_id;
        fill_path_record->data.Color = ((GpSolidFill *)brush)->color;
    }
    else
    {
        fill_path_record->Header.Flags = path_id;
        fill_path_record->data.BrushId = brush_id;
    }

    METAFILE_WriteRecords(metafile);
    metafile_add_path(metafile, path, NULL);
    return Ok;
}

GpStatus METAFILE_FillEllipse(GpMetafile *metafile, GpBrush *brush, GpRectF *rect)
{
    EmfPlusFillEllipse *record;
    DWORD brush_id = -1;
    BOOL inline_color;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    inline_color = brush->bt == BrushTypeSolidColor;
    if (!inline_color)
    {
        stat = METAFILE_AddBrushObject(metafile, brush, &brush_id);
        if (stat != Ok) return stat;
    }

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeFillEllipse, FIELD_OFFSET(EmfPlusFillEllipse, RectData) +
        (is_integer_rect(rect) ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)), (void **)&record);
    if (stat != Ok) return stat;
    if (inline_color)
    {
        record->Header.Flags = 0x8000;
        record->BrushId = ((GpSolidFill *)brush)->color;
    }
    else
        record->BrushId = brush_id;

    if (is_integer_rect(rect))
    {
        record->Header.Flags |= 0x4000;
        record->RectData.rect.X = (SHORT)rect->X;
        record->RectData.rect.Y = (SHORT)rect->Y;
        record->RectData.rect.Width = (SHORT)rect->Width;
        record->RectData.rect.Height = (SHORT)rect->Height;
    }
    else
        memcpy(&record->RectData.rectF, rect, sizeof(*rect));

    METAFILE_WriteRecords(metafile);
    metafile_add_rect(metafile, rect, NULL);
    return Ok;
}

GpStatus METAFILE_FillPie(GpMetafile *metafile, GpBrush *brush, const GpRectF *rect,
        REAL startAngle, REAL sweepAngle)
{
    BOOL is_int_rect, inline_color;
    EmfPlusFillPie *record;
    DWORD brush_id = -1;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    inline_color = brush->bt == BrushTypeSolidColor;
    if (!inline_color)
    {
        stat = METAFILE_AddBrushObject(metafile, brush, &brush_id);
        if (stat != Ok) return stat;
    }

    is_int_rect = is_integer_rect(rect);

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeFillPie,
            FIELD_OFFSET(EmfPlusFillPie, RectData) + (is_int_rect ? sizeof(EmfPlusRect) : sizeof(EmfPlusRectF)),
            (void **)&record);
    if (stat != Ok) return stat;
    if (inline_color)
    {
        record->Header.Flags = 0x8000;
        record->BrushId = ((GpSolidFill *)brush)->color;
    }
    else
        record->BrushId = brush_id;

    record->StartAngle = startAngle;
    record->SweepAngle = sweepAngle;

    if (is_int_rect)
    {
        record->Header.Flags |= 0x4000;
        record->RectData.rect.X = (SHORT)rect->X;
        record->RectData.rect.Y = (SHORT)rect->Y;
        record->RectData.rect.Width = (SHORT)rect->Width;
        record->RectData.rect.Height = (SHORT)rect->Height;
    }
    else
        memcpy(&record->RectData.rectF, rect, sizeof(*rect));

    METAFILE_WriteRecords(metafile);
    metafile_add_rect(metafile, rect, NULL);
    return Ok;
}

static GpStatus METAFILE_AddFontObject(GpMetafile *metafile, GDIPCONST GpFont *font, DWORD *id)
{
    EmfPlusObject *object_record;
    EmfPlusFont *font_record;
    GpStatus stat;
    INT fn_len;
    INT style;

    *id = -1;

    if (metafile->metafile_type != MetafileTypeEmfPlusOnly &&
            metafile->metafile_type != MetafileTypeEmfPlusDual)
        return Ok;

    /* The following cast is ugly, but GdipGetFontStyle does treat
       its first parameter as const. */
    stat = GdipGetFontStyle((GpFont*)font, &style);
    if (stat != Ok)
        return stat;

    fn_len = lstrlenW(font->family->FamilyName);
    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeObject,
        FIELD_OFFSET(EmfPlusObject, ObjectData.font.FamilyName[(fn_len + 1) & ~1]),
        (void**)&object_record);
    if (stat != Ok)
        return stat;

    *id = METAFILE_AddObjectId(metafile);

    object_record->Header.Flags = *id | ObjectTypeFont << 8;

    font_record = &object_record->ObjectData.font;
    font_record->Version = VERSION_MAGIC2;
    font_record->EmSize = font->emSize;
    font_record->SizeUnit = font->unit;
    font_record->FontStyleFlags = style;
    font_record->Reserved = 0;
    font_record->Length = fn_len;

    memcpy(font_record->FamilyName, font->family->FamilyName,
        fn_len * sizeof(*font->family->FamilyName));

    return Ok;
}

GpStatus METAFILE_DrawDriverString(GpMetafile *metafile, GDIPCONST UINT16 *text, INT length,
    GDIPCONST GpFont *font, GDIPCONST GpStringFormat *format, GDIPCONST GpBrush *brush,
    GDIPCONST PointF *positions, INT flags, GDIPCONST GpMatrix *matrix)
{
    DWORD brush_id;
    DWORD font_id;
    DWORD alloc_size;
    GpStatus stat;
    EmfPlusDrawDriverString *draw_string_record;
    BYTE *cursor;
    BOOL inline_color;
    BOOL include_matrix = FALSE;

    if (length <= 0)
        return InvalidParameter;

    if (metafile->metafile_type != MetafileTypeEmfPlusOnly &&
            metafile->metafile_type != MetafileTypeEmfPlusDual)
    {
        FIXME("metafile type not supported: %i\n", metafile->metafile_type);
        return NotImplemented;
    }

    stat = METAFILE_AddFontObject(metafile, font, &font_id);
    if (stat != Ok)
        return stat;

    inline_color = (brush->bt == BrushTypeSolidColor);
    if (!inline_color)
    {
        stat = METAFILE_AddBrushObject(metafile, brush, &brush_id);
        if (stat != Ok)
            return stat;
    }

    if (matrix)
    {
        BOOL identity;

        stat = GdipIsMatrixIdentity(matrix, &identity);
        if (stat != Ok)
           return stat;

        include_matrix = !identity;
    }

    alloc_size = FIELD_OFFSET(EmfPlusDrawDriverString, VariableData) +
        length * (sizeof(*text) + sizeof(*positions));

    if (include_matrix)
        alloc_size += sizeof(*matrix);

    /* Pad record to DWORD alignment. */
    alloc_size = (alloc_size + 3) & ~3;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeDrawDriverString, alloc_size, (void**)&draw_string_record);
    if (stat != Ok)
        return stat;

    draw_string_record->Header.Flags = font_id;
    draw_string_record->DriverStringOptionsFlags = flags;
    draw_string_record->MatrixPresent = include_matrix;
    draw_string_record->GlyphCount = length;

    if (inline_color)
    {
        draw_string_record->Header.Flags |= 0x8000;
        draw_string_record->brush.Color = ((GpSolidFill*)brush)->color;
    }
    else
        draw_string_record->brush.BrushId = brush_id;

    cursor = &draw_string_record->VariableData[0];

    memcpy(cursor, text, length * sizeof(*text));
    cursor += length * sizeof(*text);

    if (flags & DriverStringOptionsRealizedAdvance)
    {
        static BOOL fixme_written = FALSE;

        /* Native never writes DriverStringOptionsRealizedAdvance. Instead,
           in the case of RealizedAdvance, each glyph position is computed
           and serialized.

           While native GDI+ is capable of playing back metafiles with this
           flag set, it is possible that some application might rely on
           metafiles produced from GDI+ not setting this flag. Ideally we
           would also compute the position of each glyph here, serialize those
           values, and not set DriverStringOptionsRealizedAdvance. */
        if (!fixme_written)
        {
            fixme_written = TRUE;
            FIXME("serializing RealizedAdvance flag and single GlyphPos with padding\n");
        }

        *((PointF*)cursor) = *positions;
    }
    else
        memcpy(cursor, positions, length * sizeof(*positions));

    if (include_matrix)
    {
        cursor += length * sizeof(*positions);
        memcpy(cursor, matrix, sizeof(*matrix));
    }

    METAFILE_WriteRecords(metafile);

    return Ok;
}

GpStatus METAFILE_FillRegion(GpMetafile* metafile, GpBrush* brush, GpRegion* region)
{
    GpStatus stat;
    DWORD brush_id;
    DWORD region_id;
    EmfPlusFillRegion *fill_region_record;
    BOOL inline_color;

    if (metafile->metafile_type != MetafileTypeEmfPlusOnly &&
            metafile->metafile_type != MetafileTypeEmfPlusDual)
    {
        FIXME("metafile type not supported: %i\n", metafile->metafile_type);
        return NotImplemented;
    }

    inline_color = (brush->bt == BrushTypeSolidColor);
    if (!inline_color)
    {
        stat = METAFILE_AddBrushObject(metafile, brush, &brush_id);
        if (stat != Ok)
            return stat;
    }

    stat = METAFILE_AddRegionObject(metafile, region, &region_id);
    if (stat != Ok)
        return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeFillRegion, sizeof(EmfPlusFillRegion),
        (void**)&fill_region_record);
    if (stat != Ok)
        return stat;

    fill_region_record->Header.Flags = region_id;

    if (inline_color)
    {
        fill_region_record->Header.Flags |= 0x8000;
        fill_region_record->data.Color = ((GpSolidFill*)brush)->color;
    }
    else
        fill_region_record->data.BrushId = brush_id;

    METAFILE_WriteRecords(metafile);

    return Ok;
}

GpStatus METAFILE_DrawRectangles(GpMetafile *metafile, GpPen *pen, const GpRectF *rects, INT count)
{
    EmfPlusDrawRects *record;
    GpStatus stat;
    BOOL integer_rects = TRUE;
    DWORD pen_id;
    int i;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AddPenObject(metafile, pen, &pen_id);
    if (stat != Ok) return stat;

    for (i = 0; i < count; i++)
    {
        if (!is_integer_rect(&rects[i]))
        {
            integer_rects = FALSE;
            break;
        }
    }

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeDrawRects, FIELD_OFFSET(EmfPlusDrawRects, RectData) +
        count * (integer_rects ? sizeof(record->RectData.rect) : sizeof(record->RectData.rectF)),
        (void **)&record);
    if (stat != Ok)
        return stat;

    record->Header.Flags = pen_id;
    if (integer_rects)
        record->Header.Flags |= 0x4000;
    record->Count = count;

    if (integer_rects)
    {
        for (i = 0; i < count; i++)
        {
            record->RectData.rect[i].X = (SHORT)rects[i].X;
            record->RectData.rect[i].Y = (SHORT)rects[i].Y;
            record->RectData.rect[i].Width = (SHORT)rects[i].Width;
            record->RectData.rect[i].Height = (SHORT)rects[i].Height;
        }
    }
    else
        memcpy(record->RectData.rectF, rects, sizeof(*rects) * count);

    METAFILE_WriteRecords(metafile);
    for (i = 0; i < count; i++)
        metafile_add_rect(metafile, &rects[i], pen);

    return Ok;
}

GpStatus METAFILE_DrawArc(GpMetafile *metafile, GpPen *pen, const GpRectF *rect, REAL startAngle, REAL sweepAngle)
{
    EmfPlusDrawArc *record;
    GpStatus stat;
    BOOL integer_rect;
    DWORD pen_id;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AddPenObject(metafile, pen, &pen_id);
    if (stat != Ok) return stat;

    integer_rect = is_integer_rect(rect);

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeDrawArc, FIELD_OFFSET(EmfPlusDrawArc, RectData) +
        (integer_rect ? sizeof(record->RectData.rect) : sizeof(record->RectData.rectF)),
        (void **)&record);
    if (stat != Ok)
        return stat;

    record->Header.Flags = pen_id;
    if (integer_rect)
        record->Header.Flags |= 0x4000;
    record->StartAngle = startAngle;
    record->SweepAngle = sweepAngle;

    if (integer_rect)
    {
        record->RectData.rect.X = (SHORT)rect->X;
        record->RectData.rect.Y = (SHORT)rect->Y;
        record->RectData.rect.Width = (SHORT)rect->Width;
        record->RectData.rect.Height = (SHORT)rect->Height;
    }
    else
        memcpy(&record->RectData.rectF, rect, sizeof(*rect));

    METAFILE_WriteRecords(metafile);
    metafile_add_rect(metafile, rect, pen);

    return Ok;
}

GpStatus METAFILE_OffsetClip(GpMetafile *metafile, REAL dx, REAL dy)
{
    EmfPlusOffsetClip *record;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeOffsetClip,
        sizeof(*record), (void **)&record);
    if (stat != Ok)
        return stat;

    record->dx = dx;
    record->dy = dy;

    METAFILE_WriteRecords(metafile);

    return Ok;
}

GpStatus METAFILE_ResetClip(GpMetafile *metafile)
{
    EmfPlusRecordHeader *record;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeResetClip,
        sizeof(*record), (void **)&record);
    if (stat != Ok)
        return stat;

    METAFILE_WriteRecords(metafile);

    return Ok;
}

GpStatus METAFILE_SetClipPath(GpMetafile *metafile, GpPath *path, CombineMode mode)
{
    EmfPlusRecordHeader *record;
    DWORD path_id;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AddPathObject(metafile, path, &path_id);
    if (stat != Ok) return stat;

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeSetClipPath,
        sizeof(*record), (void **)&record);
    if (stat != Ok)
        return stat;

    record->Flags = ((mode & 0xf) << 8) | path_id;

    METAFILE_WriteRecords(metafile);

    return Ok;
}

GpStatus METAFILE_SetRenderingOrigin(GpMetafile *metafile, INT x, INT y)
{
    EmfPlusSetRenderingOrigin *record;
    GpStatus stat;

    if (metafile->metafile_type == MetafileTypeEmf)
    {
        FIXME("stub!\n");
        return NotImplemented;
    }

    stat = METAFILE_AllocateRecord(metafile, EmfPlusRecordTypeSetRenderingOrigin,
        sizeof(*record), (void **)&record);
    if (stat != Ok)
        return stat;

    record->x = x;
    record->y = y;

    METAFILE_WriteRecords(metafile);

    return Ok;
}
