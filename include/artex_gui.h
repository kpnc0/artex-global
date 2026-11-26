#ifndef ARTEX_GUI_H
#define ARTEX_GUI_H

#include <Raven.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "artex_db.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ARTEX_GLOW_GREEN_R  0.1608f
#define ARTEX_GLOW_GREEN_G  0.6706f
#define ARTEX_GLOW_GREEN_B  0.5294f

#define ARTEX_GLOW_ORANGE_R 1.0000f
#define ARTEX_GLOW_ORANGE_G 0.5843f
#define ARTEX_GLOW_ORANGE_B 0.0000f

#define ARTEX_GLOW_RED_R    1.0000f
#define ARTEX_GLOW_RED_G    0.2314f
#define ARTEX_GLOW_RED_B    0.1882f

#define ARTEX_GLOW_BLUE_R   0.0039f
#define ARTEX_GLOW_BLUE_G   0.3765f
#define ARTEX_GLOW_BLUE_B   0.3922f

#define ARTEX_GLOW_PINK_R   0.9882f
#define ARTEX_GLOW_PINK_G   0.1804f
#define ARTEX_GLOW_PINK_B   0.6667f

typedef enum {
    ARTEX_GLOW_NONE   = 0,
    ARTEX_GLOW_GREEN  = 1, /* #29AB87: met goals, done intents, confirmed findings */
    ARTEX_GLOW_ORANGE = 2, /* #FF9500: open/running/paused intents and open goals */
    ARTEX_GLOW_RED    = 3, /* #FF3B30: blocked/exhausted/stopped/deleted/abandoned/dismissed */
    ARTEX_GLOW_BLUE   = 4, /* #016064: conceptual roots (begin/task) & anchored assets */
    ARTEX_GLOW_PINK   = 5  /* #FC46AA: facts, hints, digests */
} artex_glow_type_t;

#define ARTEX_GUI_DEFAULT_RENDER_DISTANCE 1800.0f

typedef enum {
    ARTEX_GUI_ITEM_TASK     = 0,
    ARTEX_GUI_ITEM_EXP_NODE = 1,
    ARTEX_GUI_ITEM_ASSET    = 2
} artex_gui_item_kind_t;

typedef struct {
    uint32_t id;        /* Unique visual item ID (exp node ID, or synthetic task/asset ID) */
    int64_t raw_id;     /* Underlying DB ID */
    uint32_t parent_id; /* Primary parent visual ID */
    int parent_idx;
    artex_gui_item_kind_t item_kind;
    size_t state_index;
    int rnode;
    int in_pin;
    int out_pin;
    int depth;
    float orig_r;
    float orig_g;
    float orig_b;
    float orig_badge_r;
    float orig_badge_g;
    float orig_badge_b;
    artex_glow_type_t glow_type;
    float glow_r;
    float glow_g;
    float glow_b;
    float w;
    float h;
    float x;
    float y;
    uint8_t highlighted;
} artex_gui_item_t;

typedef struct {
    Rid graph;
    artex_gui_item_t *items;
    size_t total_items;
    int selected_rnode;
    int hovered_rnode;
    uint32_t selected_id;
    uint32_t hovered_id;
    float last_cull_cx;
    float last_cull_cy;
    float last_cull_zoom;
    float last_cull_vw;
    float last_cull_vh;
    uint32_t last_cull_selected_id;
    bool has_culled;
} artex_gui_context_t;

/* Layout & View configuration */
void artex_gui_set_vertical_view(bool enabled);
bool artex_gui_is_vertical_view(void);
void artex_gui_toggle_vertical_view(Rid graph, artex_db_t *db);

/* Task filter (0 = all tasks/explorations, >0 = specific task/exploration) */
void artex_gui_set_task_filter(int64_t task_id);
int64_t artex_gui_get_task_filter(void);

/* Subtree Focus Filtering ("See only this" / "See all") */
void artex_gui_focus_node(Rid graph, artex_db_t *db, uint32_t focus_id);
void artex_gui_reset_focus(Rid graph, artex_db_t *db);
uint32_t artex_gui_get_focus_id(void);
Rid artex_gui_get_see_only_this_menu_item(void);
Rid artex_gui_get_see_all_menu_item(void);

/* Context Menu (Read-Only navigation and view controls) */
Rid artex_gui_create_context_menu(Rid window, Rid graph, artex_db_t *db);
Rid artex_gui_get_context_menu(void);
Rid artex_gui_get_vertical_menu_item(void);
Rid artex_gui_get_parent_menu_item(void);
Rid artex_gui_get_random_child_menu_item(void);
void artex_gui_open_context_menu_for_node(Rid graph, int node, float x, float y);

/* Viewport & Camera animation */
void artex_gui_start_camera_transition(Rid graph, float target_cx, float target_cy, float target_zoom, float duration);
bool artex_gui_is_animating(void);
void artex_gui_update_animation(float dt);
void artex_gui_finish_animation(Rid graph);
void artex_gui_get_camera_target(float *target_x, float *target_y, float *target_zoom);
void artex_gui_reload_preserving_zoom(Rid graph, artex_db_t *db);

/* Node inspection and navigation */
int artex_gui_get_parent_rnode(int rnode);
size_t artex_gui_get_children_count(int rnode);
int artex_gui_get_random_child_rnode(int rnode);
int artex_gui_get_first_child_rnode(int rnode);
int artex_gui_get_next_sibling_rnode(int rnode, bool reverse);

void artex_gui_go_to_node(Rid graph, int rnode);
void artex_gui_go_to_parent(Rid graph, int rnode);
void artex_gui_go_to_random_child(Rid graph, int rnode);
void artex_gui_go_to_first_child(Rid graph, int rnode);
void artex_gui_go_to_sibling(Rid graph, int rnode, bool reverse);

/* Vim hjkl & 'f' go-to-id key handler */
bool artex_gui_handle_key(Rid graph, RKey key, Ruint modifiers);
bool artex_gui_is_find_active(void);
const char *artex_gui_get_find_input(void);
Rid artex_gui_create_find_overlay(Rid graph);
Rid artex_gui_get_find_label(void);

/* Render distance culling */
void artex_gui_set_render_distance(float distance);
float artex_gui_get_render_distance(void);
size_t artex_gui_get_rendered_node_count(void);
int artex_gui_update_render_distance(Rid graph);

/* Dual-graph DAG construction & event handling */
int artex_gui_build_dag(Rid graph, artex_db_t *db);
artex_gui_context_t *artex_gui_get_context(void);
void artex_gui_highlight_chain(Rid graph, artex_gui_context_t *ctx, int selected_rnode);
void artex_gui_highlight_immediate(Rid graph, artex_gui_context_t *ctx, int hovered_rnode);
void artex_gui_select_node(Rid graph, int rnode);
int artex_gui_handle_event(Rid widget, const REvent *event, void *user_data);
void artex_gui_cleanup_context(void);

/* Interactive entrypoint (falls back cleanly to headless if no display) */
int artex_gui_run(artex_db_t *db);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_GUI_H */
