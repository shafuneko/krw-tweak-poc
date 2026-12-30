#ifndef KRE_HUD_STAGE_H
#define KRE_HUD_STAGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    KREHUD_MAX_BOXES = 192,
    KREHUD_MAX_TEXTS = 128,
    KREHUD_MAX_LINES = 128,
    KREHUD_MAX_PRIMITIVES = 512,
    KREHUD_MAX_TEXT_BYTES = 256,
};

typedef struct {
    double x, y, w, h;
    uint32_t rgba;
    double thickness;
} KREHudBox;

typedef struct {
    double x, y;
    char text[KREHUD_MAX_TEXT_BYTES + 1];
    size_t text_length;
    uint32_t rgba;
    double size;
} KREHudText;

typedef struct {
    double x1, y1, x2, y2;
    uint32_t rgba;
    double thickness;
} KREHudLine;

typedef struct {
    KREHudBox boxes[KREHUD_MAX_BOXES];
    unsigned box_count;
    KREHudText texts[KREHUD_MAX_TEXTS];
    unsigned text_count;
    KREHudLine lines[KREHUD_MAX_LINES];
    unsigned line_count;
    unsigned accepted;
    unsigned dropped;
} KREHudStage;

typedef struct {
    int diagonal;
    double x, y, w, h;      // axis-aligned frame (boxes, horizontal/vertical lines)
    double length;          // diagonal line length
    double cx, cy;          // diagonal line center
    double transform[6];    // CGAffineTransform [a, b, c, d, tx, ty]
} KREHudLineGeometry;

void krehud_stage_reset(KREHudStage *stage);

/// Parses "#RRGGBB" or "#RRGGBBAA" (case-insensitive) into 0xRRGGBBAA.
int krehud_parse_color(const char *text, uint32_t *rgba_out);

/// Staging primitives. Return 1 when accepted, 0 when dropped/ignored.
/// thickness defaults to 1.5 when has_thickness is 0; size defaults to 12
/// when has_size is 0. Non-finite or out-of-range arguments drop the
/// primitive without throwing.
int krehud_stage_box(KREHudStage *stage, double x, double y, double w,
                     double h, const char *color, double thickness,
                     int has_thickness);
int krehud_stage_text(KREHudStage *stage, double x, double y,
                      const char *text, const char *color, double size,
                      int has_size);
int krehud_stage_line(KREHudStage *stage, double x1, double y1, double x2,
                      double y2, const char *color, double thickness,
                      int has_thickness);

/// Computes the screen-point frame (axis-aligned) or bounds/center/rotation
/// geometry (diagonal) for a staged line. Returns 1 on success.
int krehud_line_geometry(const KREHudLine *line, KREHudLineGeometry *out);

#ifdef __cplusplus
}
#endif

#endif /* KRE_HUD_STAGE_H */
