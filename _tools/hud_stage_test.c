// Host-side unit test for HUD staging/validation (app/hud_stage.c).
// Build & run: clang -std=c11 -Wall -Wextra -Iapp app/hud_stage.c _tools/hud_stage_test.c -o hud_stage_test
#include "hud_stage.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

int main(void) {
    uint32_t rgba = 0;
    check("color #RRGGBB -> opaque",
          krehud_parse_color("#FF3B30", &rgba) && rgba == 0xFF3B30FFu);
    check("color #rrggbbaa lowercase",
          krehud_parse_color("#ffffffcc", &rgba) && rgba == 0xFFFFFFCCu);
    check("color #000000A0",
          krehud_parse_color("#000000A0", &rgba) && rgba == 0x000000A0u);
    check("color missing # rejected", !krehud_parse_color("FF3B30", &rgba));
    check("color short rejected", !krehud_parse_color("#FFF", &rgba));
    check("color bad hex rejected", !krehud_parse_color("#GG0000", &rgba));
    check("color null rejected", !krehud_parse_color(NULL, &rgba));

    KREHudStage stage;
    krehud_stage_reset(&stage);

    // Boxes: default thickness, validation, drops.
    check("box accepted with default thickness",
          krehud_stage_box(&stage, 10, 20, 30, 40, "#FF3B30", 0, 0) &&
          stage.box_count == 1 && fabs(stage.boxes[0].thickness - 1.5) < 1e-9);
    check("box explicit thickness kept",
          krehud_stage_box(&stage, 0, 0, 5, 5, "#11223344", 2.25, 1) &&
          stage.boxes[1].rgba == 0x11223344u &&
          fabs(stage.boxes[1].thickness - 2.25) < 1e-9);
    unsigned dropped = stage.dropped;
    check("box w<=0 dropped",
          !krehud_stage_box(&stage, 1, 1, 0, 5, "#FF0000", 0, 0) &&
          stage.dropped == dropped + 1);
    check("box NaN dropped",
          !krehud_stage_box(&stage, NAN, 1, 5, 5, "#FF0000", 0, 0));
    check("box bad color dropped",
          !krehud_stage_box(&stage, 1, 1, 5, 5, "#12345", 0, 0));
    check("box negative thickness dropped",
          !krehud_stage_box(&stage, 1, 1, 5, 5, "#FF0000", -1, 1));
    check("box count after drops", stage.box_count == 2);

    // Text: default size, empty no-op, UTF-8 truncation at codepoint boundary.
    check("text default size 12",
          krehud_stage_text(&stage, 1, 2, "Enemy", "#FFFFFF", 0, 0) &&
          stage.text_count == 1 && stage.texts[0].size == 12.0 &&
          strcmp(stage.texts[0].text, "Enemy") == 0 &&
          stage.texts[0].text_length == 5);
    dropped = stage.dropped;
    check("empty text ignored without drop",
          !krehud_stage_text(&stage, 0, 0, "", "#FFFFFF", 12, 1) &&
          stage.dropped == dropped);
    check("text bad size dropped",
          !krehud_stage_text(&stage, 0, 0, "x", "#FFFFFF", NAN, 1));
    check("text invalid color dropped",
          !krehud_stage_text(&stage, 0, 0, "x", "white", 12, 1));
    check("text explicit size",
          krehud_stage_text(&stage, 5, 6, "distance", "#FFFFFFCC", 11, 1) &&
          stage.texts[1].size == 11.0 && stage.texts[1].rgba == 0xFFFFFFCCu);

    // 86 * "あ" = 258 UTF-8 bytes; must truncate to 255 bytes (85 chars).
    char japanese[400];
    japanese[0] = '\0';
    for (int i = 0; i < 86; ++i) strcat(japanese, "\xE3\x81\x82");
    check("long UTF-8 text truncated on codepoint boundary",
          krehud_stage_text(&stage, 0, 0, japanese, "#FFFFFF", 12, 1) &&
          stage.texts[2].text_length == 255 &&
          (unsigned char)stage.texts[2].text[254] == 0x82 &&
          stage.texts[2].text[255] == '\0');
    char ascii[400];
    memset(ascii, 'a', 300);
    ascii[300] = '\0';
    check("long ASCII text truncated to 256 bytes",
          krehud_stage_text(&stage, 0, 0, ascii, "#FFFFFF", 12, 1) &&
          stage.texts[3].text_length == KREHUD_MAX_TEXT_BYTES &&
          stage.texts[3].text[KREHUD_MAX_TEXT_BYTES] == '\0');

    // Lines + geometry.
    check("horizontal line accepted default thickness",
          krehud_stage_line(&stage, 10, 50, 90, 50, "#FFFFFFAA", 0, 0) &&
          stage.line_count == 1 && fabs(stage.lines[0].thickness - 1.5) < 1e-9);
    check("vertical line accepted",
          krehud_stage_line(&stage, 30, 10, 30, 70, "#00FF00", 2, 1) &&
          stage.line_count == 2);
    check("diagonal line accepted",
          krehud_stage_line(&stage, 0, 0, 30, 40, "#0000FF", 1, 1) &&
          stage.line_count == 3);
    check("zero length line dropped",
          !krehud_stage_line(&stage, 5, 5, 5, 5, "#FFFFFF", 1, 1));
    check("line NaN dropped",
          !krehud_stage_line(&stage, 0, 0, NAN, 4, "#FFFFFF", 1, 1));

    KREHudLineGeometry geometry;
    check("horizontal geometry",
          krehud_line_geometry(&stage.lines[0], &geometry) &&
          !geometry.diagonal && geometry.x == 10 && geometry.y == 49.25 &&
          geometry.w == 80 && geometry.h == 1.5);
    check("vertical geometry",
          krehud_line_geometry(&stage.lines[1], &geometry) &&
          !geometry.diagonal && geometry.x == 29 && geometry.y == 10 &&
          geometry.w == 2 && geometry.h == 60);
    check("diagonal geometry (3-4-5)",
          krehud_line_geometry(&stage.lines[2], &geometry) &&
          geometry.diagonal && fabs(geometry.length - 50.0) < 1e-9 &&
          geometry.cx == 15 && geometry.cy == 20 &&
          fabs(geometry.transform[0] - 0.6) < 1e-9 &&
          fabs(geometry.transform[1] - 0.8) < 1e-9 &&
          fabs(geometry.transform[2] + 0.8) < 1e-9 &&
          fabs(geometry.transform[3] - 0.6) < 1e-9 &&
          geometry.transform[4] == 0 && geometry.transform[5] == 0);

    // Caps: fill boxes to the limit plus overflow.
    krehud_stage_reset(&stage);
    for (int i = 0; i < KREHUD_MAX_BOXES; ++i) {
        if (!krehud_stage_box(&stage, i, 0, 1, 1, "#FFFFFF", 1, 1)) {
            failures++;
            printf("FAIL fill box %d\n", i);
            break;
        }
    }
    check("box pool reaches cap",
          stage.box_count == KREHUD_MAX_BOXES &&
          stage.accepted == KREHUD_MAX_BOXES);
    check("overflow box dropped",
          !krehud_stage_box(&stage, 0, 0, 1, 1, "#FFFFFF", 1, 1) &&
          stage.box_count == KREHUD_MAX_BOXES &&
          stage.dropped == 1);
    krehud_stage_reset(&stage);
    check("reset clears counters",
          stage.box_count == 0 && stage.accepted == 0 && stage.dropped == 0);

    printf("hud_stage_test: %s (%d failure(s))\n",
           failures == 0 ? "ALL PASS" : "FAILED", failures);
    return failures == 0 ? 0 : 1;
}
