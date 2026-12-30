#include "hud_stage.h"

#include <math.h>
#include <string.h>

static int krehud_hex_nibble(char c, unsigned *nibble) {
    if (c >= '0' && c <= '9') {
        *nibble = (unsigned)(c - '0');
        return 1;
    }
    if (c >= 'a' && c <= 'f') {
        *nibble = (unsigned)(c - 'a' + 10);
        return 1;
    }
    if (c >= 'A' && c <= 'F') {
        *nibble = (unsigned)(c - 'A' + 10);
        return 1;
    }
    return 0;
}

int krehud_parse_color(const char *text, uint32_t *rgba_out) {
    if (!text || !rgba_out) return 0;
    size_t length = strlen(text);
    if (length != 7 && length != 9) return 0;
    if (text[0] != '#') return 0;
    uint8_t bytes[4] = {0, 0, 0, 0xff};
    for (size_t i = 0; i < (length - 1) / 2; ++i) {
        unsigned high = 0, low = 0;
        if (!krehud_hex_nibble(text[1 + i * 2], &high) ||
            !krehud_hex_nibble(text[2 + i * 2], &low)) {
            return 0;
        }
        bytes[i] = (uint8_t)((high << 4) | low);
    }
    *rgba_out = ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
                ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
    return 1;
}

void krehud_stage_reset(KREHudStage *stage) {
    if (!stage) return;
    memset(stage, 0, sizeof(*stage));
}

int krehud_stage_box(KREHudStage *stage, double x, double y, double w,
                     double h, const char *color, double thickness,
                     int has_thickness) {
    if (!stage) return 0;
    uint32_t rgba = 0;
    if (stage->accepted >= KREHUD_MAX_PRIMITIVES ||
        stage->box_count >= KREHUD_MAX_BOXES ||
        !isfinite(x) || !isfinite(y) || !isfinite(w) || !isfinite(h) ||
        w <= 0.0 || h <= 0.0 || !krehud_parse_color(color, &rgba)) {
        stage->dropped++;
        return 0;
    }
    double line_width = has_thickness ? thickness : 1.5;
    if (!isfinite(line_width) || line_width <= 0.0) {
        stage->dropped++;
        return 0;
    }
    if (line_width > 100.0) line_width = 100.0;
    KREHudBox *box = &stage->boxes[stage->box_count++];
    box->x = x;
    box->y = y;
    box->w = w;
    box->h = h;
    box->rgba = rgba;
    box->thickness = line_width;
    stage->accepted++;
    return 1;
}

// Truncates UTF-8 text to at most KREHUD_MAX_TEXT_BYTES without cutting a
// multi-byte sequence in half.
static size_t krehud_copy_utf8(char *destination, const char *source) {
    size_t length = strlen(source);
    if (length > KREHUD_MAX_TEXT_BYTES) {
        length = KREHUD_MAX_TEXT_BYTES;
        while (length > 0 &&
               ((uint8_t)source[length] & 0xC0) == 0x80) {
            length--;
        }
    }
    memcpy(destination, source, length);
    destination[length] = '\0';
    return length;
}

int krehud_stage_text(KREHudStage *stage, double x, double y,
                      const char *text, const char *color, double size,
                      int has_size) {
    if (!stage) return 0;
    if (!text || text[0] == '\0') return 0;  // empty text: silent no-op
    uint32_t rgba = 0;
    if (stage->accepted >= KREHUD_MAX_PRIMITIVES ||
        stage->text_count >= KREHUD_MAX_TEXTS ||
        !isfinite(x) || !isfinite(y) ||
        !krehud_parse_color(color, &rgba)) {
        stage->dropped++;
        return 0;
    }
    double font_size = has_size ? size : 12.0;
    if (!isfinite(font_size) || font_size <= 0.0) {
        stage->dropped++;
        return 0;
    }
    if (font_size < 4.0) font_size = 4.0;
    if (font_size > 512.0) font_size = 512.0;
    KREHudText *entry = &stage->texts[stage->text_count++];
    entry->x = x;
    entry->y = y;
    entry->rgba = rgba;
    entry->size = font_size;
    entry->text_length = krehud_copy_utf8(entry->text, text);
    stage->accepted++;
    return 1;
}

int krehud_stage_line(KREHudStage *stage, double x1, double y1, double x2,
                      double y2, const char *color, double thickness,
                      int has_thickness) {
    if (!stage) return 0;
    uint32_t rgba = 0;
    if (stage->accepted >= KREHUD_MAX_PRIMITIVES ||
        stage->line_count >= KREHUD_MAX_LINES ||
        !isfinite(x1) || !isfinite(y1) || !isfinite(x2) || !isfinite(y2) ||
        (x1 == x2 && y1 == y2) ||
        !krehud_parse_color(color, &rgba)) {
        stage->dropped++;
        return 0;
    }
    double line_width = has_thickness ? thickness : 1.5;
    if (!isfinite(line_width) || line_width <= 0.0) {
        stage->dropped++;
        return 0;
    }
    if (line_width > 100.0) line_width = 100.0;
    KREHudLine *line = &stage->lines[stage->line_count++];
    line->x1 = x1;
    line->y1 = y1;
    line->x2 = x2;
    line->y2 = y2;
    line->rgba = rgba;
    line->thickness = line_width;
    stage->accepted++;
    return 1;
}

int krehud_line_geometry(const KREHudLine *line, KREHudLineGeometry *out) {
    if (!line || !out) return 0;
    memset(out, 0, sizeof(*out));
    double dx = line->x2 - line->x1;
    double dy = line->y2 - line->y1;
    double thickness = line->thickness > 0 ? line->thickness : 1.5;
    if (!isfinite(dx) || !isfinite(dy) || !isfinite(thickness)) return 0;
    if (dx == 0.0 && dy == 0.0) return 0;
    if (fabs(dy) < 1e-9) {
        out->diagonal = 0;
        out->x = line->x1 < line->x2 ? line->x1 : line->x2;
        out->y = line->y1 - thickness / 2.0;
        out->w = fabs(dx);
        out->h = thickness;
        return 1;
    }
    if (fabs(dx) < 1e-9) {
        out->diagonal = 0;
        out->x = line->x1 - thickness / 2.0;
        out->y = line->y1 < line->y2 ? line->y1 : line->y2;
        out->w = thickness;
        out->h = fabs(dy);
        return 1;
    }
    out->diagonal = 1;
    out->length = hypot(dx, dy);
    out->cx = (line->x1 + line->x2) / 2.0;
    out->cy = (line->y1 + line->y2) / 2.0;
    double cosine = dx / out->length;
    double sine = dy / out->length;
    out->transform[0] = cosine;
    out->transform[1] = sine;
    out->transform[2] = -sine;
    out->transform[3] = cosine;
    out->transform[4] = 0.0;
    out->transform[5] = 0.0;
    return 1;
}
