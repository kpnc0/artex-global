#define _POSIX_C_SOURCE 200809L
#include "artex_gui.h"
#include "artex.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static artex_gui_context_t *g_gui_ctx = NULL;
static int g_hovered_rnode = 0;
static bool g_vertical_view = false;
static float g_render_distance = ARTEX_GUI_DEFAULT_RENDER_DISTANCE;
static int64_t g_task_filter = 0;
static Rid g_context_menu = R_INVALID_ID;
static Rid g_menu_item_vertical = R_INVALID_ID;
static Rid g_menu_item_parent = R_INVALID_ID;
static Rid g_menu_item_random_child = R_INVALID_ID;
static Rid g_menu_item_first_child = R_INVALID_ID;
static Rid g_current_window = R_INVALID_ID;
static Rid g_current_graph = R_INVALID_ID;
static artex_db_t *g_current_db = NULL;
static int g_context_rnode = 0;
static uint32_t g_focus_id = 0;
static Rid g_menu_item_see_only_this = R_INVALID_ID;
static Rid g_menu_item_see_all = R_INVALID_ID;
static bool g_find_active = false;
static char g_find_buf[16] = {0};
static size_t g_find_len = 0;
static Rid g_find_label = R_INVALID_ID;

typedef struct {
    bool active;
    float start_cx;
    float start_cy;
    float start_zoom;
    float target_cx;
    float target_cy;
    float target_zoom;
    float elapsed;
    float duration;
} artex_camera_anim_t;

static artex_camera_anim_t g_camera_anim = {0};

static int materialize_item(Rid graph, artex_gui_context_t *ctx, size_t idx);
static void connect_links_for_item(Rid graph, artex_gui_context_t *ctx, size_t idx);

void artex_gui_set_task_filter(int64_t task_id) {
    g_task_filter = task_id > 0 ? task_id : 0;
}

int64_t artex_gui_get_task_filter(void) {
    return g_task_filter;
}

void artex_gui_set_render_distance(float distance) {
    g_render_distance = (distance > 0.0f) ? distance : 0.0f;
    if (g_gui_ctx) g_gui_ctx->has_culled = false;
}

float artex_gui_get_render_distance(void) {
    return g_render_distance;
}

size_t artex_gui_get_rendered_node_count(void) {
    if (!g_gui_ctx) return 0;
    size_t count = 0;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].rnode != 0) count++;
    }
    return count;
}

void artex_gui_start_camera_transition(Rid graph, float target_cx, float target_cy, float target_zoom, float duration) {
    if (graph == R_INVALID_ID) graph = g_current_graph;
    if (graph == R_INVALID_ID) return;

    float cur_cx = 0.0f, cur_cy = 0.0f, cur_zoom = 1.0f;
    Rnode_graph_get_view(graph, &cur_cx, &cur_cy, &cur_zoom);

    g_camera_anim.start_cx = cur_cx;
    g_camera_anim.start_cy = cur_cy;
    g_camera_anim.start_zoom = cur_zoom;
    g_camera_anim.target_cx = target_cx;
    g_camera_anim.target_cy = target_cy;
    g_camera_anim.target_zoom = target_zoom;
    g_camera_anim.elapsed = 0.0f;
    g_camera_anim.duration = (duration > 0.01f) ? duration : 0.25f;
    g_camera_anim.active = true;
}

bool artex_gui_is_animating(void) {
    return g_camera_anim.active;
}

void artex_gui_update_animation(float dt) {
    if (!g_camera_anim.active) return;
    g_camera_anim.elapsed += dt;
    float t = g_camera_anim.elapsed / g_camera_anim.duration;
    if (t >= 1.0f) {
        t = 1.0f;
        g_camera_anim.active = false;
    }
    float smooth_t = t * t * (3.0f - 2.0f * t);
    float cx = g_camera_anim.start_cx + (g_camera_anim.target_cx - g_camera_anim.start_cx) * smooth_t;
    float cy = g_camera_anim.start_cy + (g_camera_anim.target_cy - g_camera_anim.start_cy) * smooth_t;
    float zoom = g_camera_anim.start_zoom + (g_camera_anim.target_zoom - g_camera_anim.start_zoom) * smooth_t;

    if (g_current_graph != R_INVALID_ID) {
        Rnode_graph_set_view(g_current_graph, cx, cy, zoom);
        artex_gui_update_render_distance(g_current_graph);
    }
}

void artex_gui_finish_animation(Rid graph) {
    if (!g_camera_anim.active) return;
    if (graph == R_INVALID_ID) graph = g_current_graph;
    g_camera_anim.active = false;
    if (graph != R_INVALID_ID) {
        Rnode_graph_set_view(graph, g_camera_anim.target_cx, g_camera_anim.target_cy, g_camera_anim.target_zoom);
        artex_gui_update_render_distance(graph);
    }
}

void artex_gui_get_camera_target(float *target_x, float *target_y, float *target_zoom) {
    if (target_x) *target_x = g_camera_anim.target_cx;
    if (target_y) *target_y = g_camera_anim.target_cy;
    if (target_zoom) *target_zoom = g_camera_anim.target_zoom;
}

static int find_item_idx_by_rnode(int rnode) {
    if (!g_gui_ctx || rnode == 0) return -1;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].rnode == rnode) return (int)i;
    }
    return -1;
}

static int find_item_idx_by_id(uint32_t id) {
    if (!g_gui_ctx || id == 0) return -1;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].id == id) return (int)i;
    }
    return -1;
}

static artex_gui_item_t *find_item_by_rnode(int rnode) {
    int idx = find_item_idx_by_rnode(rnode);
    return (idx >= 0) ? &g_gui_ctx->items[idx] : NULL;
}

static int get_parent_item_idx(int idx) {
    if (!g_gui_ctx || idx < 0 || (size_t)idx >= g_gui_ctx->total_items) return -1;
    return g_gui_ctx->items[idx].parent_idx;
}

static int get_first_child_item_idx(int idx) {
    if (!g_gui_ctx || idx < 0 || (size_t)idx >= g_gui_ctx->total_items) return -1;
    uint32_t id = g_gui_ctx->items[idx].id;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].parent_id == id) return (int)i;
    }
    return -1;
}

static int get_random_child_item_idx(int idx) {
    if (!g_gui_ctx || idx < 0 || (size_t)idx >= g_gui_ctx->total_items) return -1;
    uint32_t id = g_gui_ctx->items[idx].id;
    size_t count = 0;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].parent_id == id) count++;
    }
    if (count == 0) return -1;
    size_t pick = (size_t)(rand() % (int)count);
    size_t seen = 0;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].parent_id == id) {
            if (seen == pick) return (int)i;
            seen++;
        }
    }
    return -1;
}

static int get_next_sibling_item_idx(int idx, bool reverse) {
    if (!g_gui_ctx || idx < 0 || (size_t)idx >= g_gui_ctx->total_items) return -1;
    uint32_t pid = g_gui_ctx->items[idx].parent_id;
    size_t count = 0;
    int cur_pos = -1;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].parent_id == pid) {
            if ((int)i == idx) cur_pos = (int)count;
            count++;
        }
    }
    if (count <= 1 || cur_pos < 0) return -1;
    int target_pos = reverse
        ? (cur_pos - 1 + (int)count) % (int)count
        : (cur_pos + 1) % (int)count;
    size_t seen = 0;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].parent_id == pid) {
            if ((int)seen == target_pos) return (int)i;
            seen++;
        }
    }
    return -1;
}

int artex_gui_get_parent_rnode(int rnode) {
    int p_idx = get_parent_item_idx(find_item_idx_by_rnode(rnode));
    return (p_idx >= 0) ? g_gui_ctx->items[p_idx].rnode : 0;
}

size_t artex_gui_get_children_count(int rnode) {
    artex_gui_item_t *cur = find_item_by_rnode(rnode);
    if (!cur || !g_gui_ctx) return 0;
    size_t count = 0;
    for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
        if (g_gui_ctx->items[i].parent_id == cur->id) count++;
    }
    return count;
}

int artex_gui_get_random_child_rnode(int rnode) {
    int c_idx = get_random_child_item_idx(find_item_idx_by_rnode(rnode));
    return (c_idx >= 0) ? g_gui_ctx->items[c_idx].rnode : 0;
}

int artex_gui_get_first_child_rnode(int rnode) {
    int c_idx = get_first_child_item_idx(find_item_idx_by_rnode(rnode));
    return (c_idx >= 0) ? g_gui_ctx->items[c_idx].rnode : 0;
}

int artex_gui_get_next_sibling_rnode(int rnode, bool reverse) {
    int s_idx = get_next_sibling_item_idx(find_item_idx_by_rnode(rnode), reverse);
    return (s_idx >= 0) ? g_gui_ctx->items[s_idx].rnode : 0;
}

static void go_to_item_idx(Rid graph, int idx) {
    if (graph == R_INVALID_ID) graph = g_current_graph;
    if (graph == R_INVALID_ID || !g_gui_ctx || idx < 0 || (size_t)idx >= g_gui_ctx->total_items) return;

    artex_gui_item_t *it = &g_gui_ctx->items[idx];
    if (it->rnode == 0) {
        if (materialize_item(graph, g_gui_ctx, (size_t)idx) != 0) {
            connect_links_for_item(graph, g_gui_ctx, (size_t)idx);
        }
    }
    if (it->rnode != 0) {
        artex_gui_select_node(graph, it->rnode);
    } else {
        g_gui_ctx->selected_id = it->id;
    }

    float cur_cx = 0.0f, cur_cy = 0.0f, cur_zoom = 1.0f;
    Rnode_graph_get_view(graph, &cur_cx, &cur_cy, &cur_zoom);
    if (cur_zoom <= 0.0f) cur_zoom = 1.0f;

    float target_cx = it->x + it->w * 0.5f;
    float target_cy = it->y + it->h * 0.5f;
    artex_gui_start_camera_transition(graph, target_cx, target_cy, cur_zoom, 0.25f);
}

void artex_gui_go_to_node(Rid graph, int rnode) {
    int idx = find_item_idx_by_rnode(rnode);
    if (idx >= 0) go_to_item_idx(graph, idx);
}

void artex_gui_go_to_parent(Rid graph, int rnode) {
    int p_idx = get_parent_item_idx(find_item_idx_by_rnode(rnode));
    if (p_idx >= 0) go_to_item_idx(graph, p_idx);
}

void artex_gui_go_to_random_child(Rid graph, int rnode) {
    int c_idx = get_random_child_item_idx(find_item_idx_by_rnode(rnode));
    if (c_idx >= 0) go_to_item_idx(graph, c_idx);
}

void artex_gui_go_to_first_child(Rid graph, int rnode) {
    int c_idx = get_first_child_item_idx(find_item_idx_by_rnode(rnode));
    if (c_idx >= 0) go_to_item_idx(graph, c_idx);
}

void artex_gui_go_to_sibling(Rid graph, int rnode, bool reverse) {
    int s_idx = get_next_sibling_item_idx(find_item_idx_by_rnode(rnode), reverse);
    if (s_idx >= 0) go_to_item_idx(graph, s_idx);
}

static void update_find_label(void) {
    if (g_find_label == R_INVALID_ID) return;
    if (!g_find_active) {
        Rlabel_set_text(g_find_label, "");
        Rwidget_set_visibility(g_find_label, R_COLLAPSED);
        return;
    }
    char msg[32];
    snprintf(msg, sizeof(msg), "f: %s", g_find_buf);
    Rlabel_set_text(g_find_label, msg);
    Rwidget_set_visibility(g_find_label, R_VISIBLE);
}

bool artex_gui_is_find_active(void) { return g_find_active; }
const char *artex_gui_get_find_input(void) { return g_find_buf; }
Rid artex_gui_get_find_label(void) { return g_find_label; }

Rid artex_gui_create_find_overlay(Rid graph) {
    Rid overlay = Rwidget_create(R_WIDGET_OVERLAY);
    if (graph != R_INVALID_ID) {
        Rwidget_add_child(overlay, graph);
        Rslot_set_halign(graph, R_HALIGN_FILL);
        Rslot_set_valign(graph, R_VALIGN_FILL);
    }

    g_find_label = Rlabel_create("");
    Rlabel_set_text_size(g_find_label, 11.0f);
    Rlabel_set_color(g_find_label, 1.0f, 0.85f, 0.0f, 1.0f);
    Rwidget_set_hit_testable(g_find_label, R_FALSE);
    Rwidget_set_visibility(g_find_label, R_COLLAPSED);
    Rwidget_add_child(overlay, g_find_label);
    Rslot_set_halign(g_find_label, R_HALIGN_LEFT);
    Rslot_set_valign(g_find_label, R_VALIGN_BOTTOM);
    Rslot_set_padding(g_find_label, 10.0f, 0.0f, 0.0f, 8.0f);
    update_find_label();
    return overlay;
}

bool artex_gui_handle_key(Rid graph, RKey key, Ruint modifiers) {
    if (graph == R_INVALID_ID) graph = g_current_graph;
    if (!g_gui_ctx) return false;
    if (modifiers & (R_MOD_CTRL | R_MOD_ALT | R_MOD_SUPER)) return false;

    if (key == (RKey)'f') key = R_KEY_F;
    else if (key == (RKey)'h') key = R_KEY_H;
    else if (key == (RKey)'j') key = R_KEY_J;
    else if (key == (RKey)'k') key = R_KEY_K;
    else if (key == (RKey)'l') key = R_KEY_L;

    if (g_find_active) {
        if (key >= R_KEY_0 && key <= R_KEY_9) {
            if (g_find_len + 1 < sizeof(g_find_buf)) {
                g_find_buf[g_find_len++] = (char)('0' + (key - R_KEY_0));
                g_find_buf[g_find_len] = '\0';
                update_find_label();
            }
            return true;
        }
        if (key >= R_KEY_KP_0 && key <= R_KEY_KP_9) {
            if (g_find_len + 1 < sizeof(g_find_buf)) {
                g_find_buf[g_find_len++] = (char)('0' + (key - R_KEY_KP_0));
                g_find_buf[g_find_len] = '\0';
                update_find_label();
            }
            return true;
        }
        if (key == R_KEY_BACKSPACE) {
            if (g_find_len > 0) {
                g_find_buf[--g_find_len] = '\0';
                update_find_label();
            }
            return true;
        }
        if (key == R_KEY_ENTER || key == R_KEY_KP_ENTER || key == (RKey)'\n' || key == (RKey)'\r') {
            uint32_t target_id = 0;
            if (g_find_len > 0) {
                unsigned long val = strtoul(g_find_buf, NULL, 10);
                if (val > 0 && val <= UINT32_MAX) target_id = (uint32_t)val;
            }
            g_find_active = false;
            g_find_len = 0;
            g_find_buf[0] = '\0';
            update_find_label();
            if (target_id > 0) {
                int idx = find_item_idx_by_id(target_id);
                if (idx >= 0) go_to_item_idx(graph, idx);
            }
            return true;
        }
        if (key == R_KEY_ESCAPE || key == R_KEY_F) {
            g_find_active = false;
            g_find_len = 0;
            g_find_buf[0] = '\0';
            update_find_label();
            return true;
        }
        return true;
    }

    if (key == R_KEY_F) {
        g_find_active = true;
        g_find_len = 0;
        g_find_buf[0] = '\0';
        update_find_label();
        return true;
    }

    int cur_idx = -1;
    if (g_gui_ctx->selected_id != 0) cur_idx = find_item_idx_by_id(g_gui_ctx->selected_id);
    if (cur_idx < 0) {
        int target = (g_gui_ctx->selected_rnode != 0) ? g_gui_ctx->selected_rnode : g_context_rnode;
        cur_idx = find_item_idx_by_rnode(target);
    }
    if (cur_idx < 0) return false;

    if (key == R_KEY_H) {
        int p = get_parent_item_idx(cur_idx);
        if (p >= 0) { go_to_item_idx(graph, p); return true; }
    } else if (key == R_KEY_J) {
        int s = get_next_sibling_item_idx(cur_idx, false);
        if (s >= 0) { go_to_item_idx(graph, s); return true; }
    } else if (key == R_KEY_K) {
        int s = get_next_sibling_item_idx(cur_idx, true);
        if (s >= 0) { go_to_item_idx(graph, s); return true; }
    } else if (key == R_KEY_L) {
        int c = get_first_child_item_idx(cur_idx);
        if (c >= 0) { go_to_item_idx(graph, c); return true; }
    }
    return false;
}

static void on_go_to_parent_clicked(Rid item, void *user_data) {
    (void)item; (void)user_data;
    int target = (g_context_rnode != 0) ? g_context_rnode : (g_gui_ctx ? g_gui_ctx->selected_rnode : 0);
    if (target != 0) artex_gui_go_to_parent(g_current_graph, target);
}

static void on_go_to_random_child_clicked(Rid item, void *user_data) {
    (void)item; (void)user_data;
    int target = (g_context_rnode != 0) ? g_context_rnode : (g_gui_ctx ? g_gui_ctx->selected_rnode : 0);
    if (target != 0) artex_gui_go_to_random_child(g_current_graph, target);
}

static void on_go_to_first_child_clicked(Rid item, void *user_data) {
    (void)item; (void)user_data;
    int target = (g_context_rnode != 0) ? g_context_rnode : (g_gui_ctx ? g_gui_ctx->selected_rnode : 0);
    if (target != 0) artex_gui_go_to_first_child(g_current_graph, target);
}

void artex_gui_focus_node(Rid graph, artex_db_t *db, uint32_t focus_id) {
    if (focus_id == 0) return;
    g_focus_id = focus_id;
    if (graph == R_INVALID_ID) graph = g_current_graph;
    if (!db) db = g_current_db;
    if (graph != R_INVALID_ID && db) {
        Rnode_graph_clear(graph);
        Rnode_graph_set_view(graph, 0.0f, 0.0f, 1.0f);
        artex_gui_build_dag(graph, db);
        Rnode_graph_frame_all(graph);
        artex_gui_update_render_distance(graph);
    }
}

void artex_gui_reset_focus(Rid graph, artex_db_t *db) {
    g_focus_id = 0;
    if (graph == R_INVALID_ID) graph = g_current_graph;
    if (!db) db = g_current_db;
    if (graph != R_INVALID_ID && db) {
        Rnode_graph_clear(graph);
        Rnode_graph_set_view(graph, 0.0f, 0.0f, 1.0f);
        artex_gui_build_dag(graph, db);
        Rnode_graph_frame_all(graph);
        artex_gui_update_render_distance(graph);
    }
}

uint32_t artex_gui_get_focus_id(void) { return g_focus_id; }
Rid artex_gui_get_see_only_this_menu_item(void) { return g_menu_item_see_only_this; }
Rid artex_gui_get_see_all_menu_item(void) { return g_menu_item_see_all; }

static void on_see_only_this_clicked(Rid item, void *user_data) {
    (void)item; (void)user_data;
    int target = (g_context_rnode != 0) ? g_context_rnode : (g_gui_ctx ? g_gui_ctx->selected_rnode : 0);
    artex_gui_item_t *it = find_item_by_rnode(target);
    if (it && it->id != 0) artex_gui_focus_node(g_current_graph, g_current_db, it->id);
}

static void on_see_all_clicked(Rid item, void *user_data) {
    (void)item; (void)user_data;
    artex_gui_reset_focus(g_current_graph, g_current_db);
}

void artex_gui_set_vertical_view(bool enabled) {
    g_vertical_view = enabled;
    if (g_menu_item_vertical != R_INVALID_ID) {
        Rmenu_item_set_checked(g_menu_item_vertical, g_vertical_view ? 1 : 0);
    }
}

bool artex_gui_is_vertical_view(void) { return g_vertical_view; }

void artex_gui_toggle_vertical_view(Rid graph, artex_db_t *db) {
    g_vertical_view = !g_vertical_view;
    if (g_menu_item_vertical != R_INVALID_ID) {
        Rmenu_item_set_checked(g_menu_item_vertical, g_vertical_view ? 1 : 0);
    }
    if (graph != R_INVALID_ID && db) {
        float cur_cx = 0.0f, cur_cy = 0.0f, cur_zoom = 1.0f;
        Rnode_graph_get_view(graph, &cur_cx, &cur_cy, &cur_zoom);
        Rnode_graph_clear(graph);
        if (cur_zoom > 0.0f) Rnode_graph_set_view(graph, cur_cx, cur_cy, cur_zoom);
        artex_gui_build_dag(graph, db);
        if (cur_zoom <= 0.0f) {
            Rnode_graph_frame_all(graph);
            artex_gui_update_render_distance(graph);
        }
    }
}

void artex_gui_reload_preserving_zoom(Rid graph, artex_db_t *db) {
    if (graph == R_INVALID_ID || !db) return;

    float cur_cx = 0.0f, cur_cy = 0.0f, cur_zoom = 1.0f;
    Rnode_graph_get_view(graph, &cur_cx, &cur_cy, &cur_zoom);

    uint32_t sel_id = 0;
    if (g_gui_ctx) {
        sel_id = g_gui_ctx->selected_id;
        if (sel_id == 0 && g_gui_ctx->selected_rnode != 0) {
            for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
                if (g_gui_ctx->items[i].rnode == g_gui_ctx->selected_rnode) {
                    sel_id = g_gui_ctx->items[i].id;
                    break;
                }
            }
        }
    }

    Rnode_graph_clear(graph);
    if (cur_zoom > 0.0f) Rnode_graph_set_view(graph, cur_cx, cur_cy, cur_zoom);
    artex_gui_build_dag(graph, db);

    if (cur_zoom <= 0.0f) {
        Rnode_graph_frame_all(graph);
        artex_gui_update_render_distance(graph);
    }

    if (sel_id != 0 && g_gui_ctx) {
        g_gui_ctx->selected_id = sel_id;
        for (size_t i = 0; i < g_gui_ctx->total_items; i++) {
            if (g_gui_ctx->items[i].id == sel_id && g_gui_ctx->items[i].rnode != 0) {
                g_gui_ctx->selected_rnode = g_gui_ctx->items[i].rnode;
                artex_gui_highlight_chain(graph, g_gui_ctx, g_gui_ctx->items[i].rnode);
                Rnode_graph_select_node(graph, g_gui_ctx->items[i].rnode, 0);
                break;
            }
        }
    }
}

static void on_toggle_vertical_view_clicked(Rid item, void *user_data) {
    (void)item; (void)user_data;
    artex_gui_toggle_vertical_view(g_current_graph, g_current_db);
}

static void on_frame_all_clicked(Rid item, void *user_data) {
    (void)item; (void)user_data;
    if (g_current_graph != R_INVALID_ID) {
        Rnode_graph_frame_all(g_current_graph);
        artex_gui_update_render_distance(g_current_graph);
    }
}

static void on_graph_context_menu(Rid graph, int node, float x, float y, void *user_data) {
    Rid win = (Rid)(uintptr_t)user_data;
    if (win == R_INVALID_ID) win = g_current_window;
    g_context_rnode = node;

    if (node != 0) artex_gui_select_node(graph, node);
    if (g_menu_item_vertical != R_INVALID_ID) {
        Rmenu_item_set_checked(g_menu_item_vertical, g_vertical_view ? 1 : 0);
    }

    int parent_rnode = (node != 0) ? artex_gui_get_parent_rnode(node) : 0;
    size_t child_count = (node != 0) ? artex_gui_get_children_count(node) : 0;

    if (g_menu_item_parent != R_INVALID_ID) Rwidget_set_enabled(g_menu_item_parent, parent_rnode != 0 ? 1 : 0);
    if (g_menu_item_first_child != R_INVALID_ID) Rwidget_set_enabled(g_menu_item_first_child, child_count > 0 ? 1 : 0);
    if (g_menu_item_random_child != R_INVALID_ID) Rwidget_set_enabled(g_menu_item_random_child, child_count > 0 ? 1 : 0);
    if (g_menu_item_see_only_this != R_INVALID_ID) Rwidget_set_enabled(g_menu_item_see_only_this, (node != 0) ? 1 : 0);
    if (g_menu_item_see_all != R_INVALID_ID) Rwidget_set_enabled(g_menu_item_see_all, (g_focus_id != 0) ? 1 : 0);

    if (g_context_menu != R_INVALID_ID && win != R_INVALID_ID) {
        Rmenu_open(g_context_menu, win, x, y);
    }
}

void artex_gui_open_context_menu_for_node(Rid graph, int node, float x, float y) {
    on_graph_context_menu(graph, node, x, y, (void *)(uintptr_t)g_current_window);
}

Rid artex_gui_create_context_menu(Rid window, Rid graph, artex_db_t *db) {
    g_current_window = window;
    g_current_graph = graph;
    g_current_db = db;

    g_context_menu = Rwidget_create(R_WIDGET_MENU);

    g_menu_item_parent = Rmenu_add_item(g_context_menu, "Go to Parent (h)");
    Rmenu_item_set_clicked_callback(g_menu_item_parent, on_go_to_parent_clicked, NULL);

    g_menu_item_first_child = Rmenu_add_item(g_context_menu, "Go to First Child (l)");
    Rmenu_item_set_clicked_callback(g_menu_item_first_child, on_go_to_first_child_clicked, NULL);

    g_menu_item_random_child = Rmenu_add_item(g_context_menu, "Go to Random Child");
    Rmenu_item_set_clicked_callback(g_menu_item_random_child, on_go_to_random_child_clicked, NULL);

    Rmenu_add_separator(g_context_menu);

    g_menu_item_vertical = Rmenu_add_item(g_context_menu, "Vertical View");
    Rmenu_item_set_checkable(g_menu_item_vertical, 1);
    Rmenu_item_set_checked(g_menu_item_vertical, g_vertical_view ? 1 : 0);
    Rmenu_item_set_clicked_callback(g_menu_item_vertical, on_toggle_vertical_view_clicked, NULL);

    Rmenu_add_separator(g_context_menu);
    Rid item_frame = Rmenu_add_item(g_context_menu, "Center / Frame All");
    Rmenu_item_set_clicked_callback(item_frame, on_frame_all_clicked, NULL);

    Rmenu_add_separator(g_context_menu);
    g_menu_item_see_only_this = Rmenu_add_item(g_context_menu, "See only this");
    Rmenu_item_set_clicked_callback(g_menu_item_see_only_this, on_see_only_this_clicked, NULL);

    g_menu_item_see_all = Rmenu_add_item(g_context_menu, "See all");
    Rmenu_item_set_clicked_callback(g_menu_item_see_all, on_see_all_clicked, NULL);

    if (graph != R_INVALID_ID) {
        Rwidget_set_context_menu(graph, g_context_menu);
        Rnode_graph_set_context_callback(graph, on_graph_context_menu, (void *)(uintptr_t)window);
    }
    return g_context_menu;
}

Rid artex_gui_get_context_menu(void) { return g_context_menu; }
Rid artex_gui_get_vertical_menu_item(void) { return g_menu_item_vertical; }
Rid artex_gui_get_parent_menu_item(void) { return g_menu_item_parent; }
Rid artex_gui_get_random_child_menu_item(void) { return g_menu_item_random_child; }

static const char *get_glow_border_color(artex_glow_type_t t) {
    switch (t) {
        case ARTEX_GLOW_GREEN:  return "#29AB87";
        case ARTEX_GLOW_ORANGE: return "#FF9500";
        case ARTEX_GLOW_RED:    return "#FF3B30";
        case ARTEX_GLOW_BLUE:   return "#016064";
        case ARTEX_GLOW_PINK:   return "#FC46AA";
        case ARTEX_GLOW_NONE:
        default:                return "#333333";
    }
}

static void set_glow(artex_gui_item_t *it, artex_glow_type_t t) {
    it->glow_type = t;
    switch (t) {
        case ARTEX_GLOW_GREEN:  it->glow_r = ARTEX_GLOW_GREEN_R;  it->glow_g = ARTEX_GLOW_GREEN_G;  it->glow_b = ARTEX_GLOW_GREEN_B;  break;
        case ARTEX_GLOW_ORANGE: it->glow_r = ARTEX_GLOW_ORANGE_R; it->glow_g = ARTEX_GLOW_ORANGE_G; it->glow_b = ARTEX_GLOW_ORANGE_B; break;
        case ARTEX_GLOW_RED:    it->glow_r = ARTEX_GLOW_RED_R;    it->glow_g = ARTEX_GLOW_RED_G;    it->glow_b = ARTEX_GLOW_RED_B;    break;
        case ARTEX_GLOW_BLUE:   it->glow_r = ARTEX_GLOW_BLUE_R;   it->glow_g = ARTEX_GLOW_BLUE_G;   it->glow_b = ARTEX_GLOW_BLUE_B;   break;
        case ARTEX_GLOW_PINK:   it->glow_r = ARTEX_GLOW_PINK_R;   it->glow_g = ARTEX_GLOW_PINK_G;   it->glow_b = ARTEX_GLOW_PINK_B;   break;
        default:                it->glow_r = 0.5f; it->glow_g = 0.5f; it->glow_b = 0.5f; break;
    }
}

static void wrap_text(const char *in, char *out, size_t out_sz, int max_line) {
    if (!in || !out || out_sz == 0) return;
    size_t in_len = strlen(in);
    size_t out_idx = 0;
    int line_len = 0;
    for (size_t i = 0; i < in_len && out_idx + 2 < out_sz; i++) {
        char c = in[i];
        if (c == '\n') {
            out[out_idx++] = '\n';
            line_len = 0;
        } else if (line_len >= max_line && (c == ' ' || c == '\t')) {
            out[out_idx++] = '\n';
            line_len = 0;
        } else {
            out[out_idx++] = c;
            line_len++;
        }
    }
    out[out_idx] = '\0';
}

static void format_card_title(char *out, size_t out_sz, const char *prefix, const char *text, size_t max_text_len) {
    if (!text) text = "";
    if (strlen(text) > max_text_len) {
        snprintf(out, out_sz, "%s %.*s...", prefix ? prefix : "", (int)max_text_len, text);
    } else {
        snprintf(out, out_sz, "%s %s", prefix ? prefix : "", text);
    }
}

static void compute_semantic_glows(artex_gui_item_t *items, size_t total_items, const artex_db_t *db) {
    if (!items || !db) return;
    for (size_t i = 0; i < total_items; i++) {
        if (items[i].item_kind == ARTEX_GUI_ITEM_TASK || items[i].item_kind == ARTEX_GUI_ITEM_ASSET) {
            set_glow(&items[i], ARTEX_GLOW_BLUE);
            continue;
        }
        if (items[i].item_kind == ARTEX_GUI_ITEM_EXP_NODE && items[i].state_index < db->node_count) {
            const artex_exp_node_t *n = &db->nodes[items[i].state_index];
            if (strcmp(n->kind, "begin") == 0) {
                set_glow(&items[i], ARTEX_GLOW_BLUE);
            } else if (strcmp(n->kind, "goal") == 0) {
                if (strcmp(n->state, "met") == 0) set_glow(&items[i], ARTEX_GLOW_GREEN);
                else if (strcmp(n->state, "abandoned") == 0) set_glow(&items[i], ARTEX_GLOW_RED);
                else set_glow(&items[i], ARTEX_GLOW_ORANGE);
            } else if (strcmp(n->kind, "intent") == 0) {
                if (strcmp(n->state, "done") == 0) set_glow(&items[i], ARTEX_GLOW_GREEN);
                else if (strcmp(n->state, "blocked") == 0 || strcmp(n->state, "exhausted") == 0 ||
                         strcmp(n->state, "stopped") == 0 || strcmp(n->state, "deleted") == 0) {
                    set_glow(&items[i], ARTEX_GLOW_RED);
                } else {
                    set_glow(&items[i], ARTEX_GLOW_ORANGE);
                }
            } else if (strcmp(n->kind, "finding") == 0) {
                if (strcmp(n->state, "confirmed") == 0) set_glow(&items[i], ARTEX_GLOW_GREEN);
                else set_glow(&items[i], ARTEX_GLOW_RED);
            } else {
                /* fact, hint, digest */
                if (strcmp(n->state, "dismissed") == 0) set_glow(&items[i], ARTEX_GLOW_RED);
                else set_glow(&items[i], ARTEX_GLOW_PINK);
            }
        }
    }
}

static void apply_item_visuals(Rid graph, artex_gui_context_t *ctx, size_t idx) {
    if (!ctx || idx >= ctx->total_items) return;
    artex_gui_item_t *it = &ctx->items[idx];
    if (it->rnode == 0) return;

    uint32_t active_id = (ctx->selected_id != 0) ? ctx->selected_id : ctx->hovered_id;
    if (active_id == 0) {
        Rnode_graph_set_node_color(graph, it->rnode, it->orig_r, it->orig_g, it->orig_b);
        Rnode_graph_set_node_badge_color(graph, it->rnode, it->orig_badge_r, it->orig_badge_g, it->orig_badge_b);
        Rnode_graph_set_node_active(graph, it->rnode, 1);
        Rnode_graph_set_node_active_color(graph, it->rnode, it->glow_r, it->glow_g, it->glow_b);
        Rnode_graph_set_node_style(graph, it->rnode, "BorderColor", get_glow_border_color(it->glow_type));
        Rnode_graph_set_node_style(graph, it->rnode, "Glow", (it->glow_type != ARTEX_GLOW_NONE) ? "1" : "0");

        if (it->out_pin > 0) {
            Rnode_graph_set_pin_emphasis(graph, it->out_pin, 0);
            Rnode_graph_set_pin_style(graph, it->out_pin, "Color", "#ffffff");
            Rnode_graph_set_pin_style(graph, it->out_pin, "Glow", "0");
        }
        if (it->in_pin > 0) {
            Rnode_graph_set_pin_emphasis(graph, it->in_pin, 0);
            Rnode_graph_set_pin_style(graph, it->in_pin, "Color", "#ffffff");
            Rnode_graph_set_pin_style(graph, it->in_pin, "Glow", "0");
        }
        return;
    }

    if (it->highlighted) {
        Rnode_graph_set_node_active(graph, it->rnode, 1);
        if (it->id == active_id) {
            Rnode_graph_set_node_active_color(graph, it->rnode, 1.0f, 1.0f, 1.0f);
            Rnode_graph_set_node_style(graph, it->rnode, "BorderColor", "#ffffff");
        } else {
            Rnode_graph_set_node_active_color(graph, it->rnode, it->glow_r, it->glow_g, it->glow_b);
            Rnode_graph_set_node_style(graph, it->rnode, "BorderColor", get_glow_border_color(it->glow_type));
        }
        Rnode_graph_set_node_style(graph, it->rnode, "Glow", "1");
        Rnode_graph_set_node_color(graph, it->rnode, 0.22f, 0.22f, 0.22f);
        Rnode_graph_set_node_badge_color(graph, it->rnode, 0.32f, 0.32f, 0.32f);
    } else {
        Rnode_graph_set_node_active(graph, it->rnode, 0);
        Rnode_graph_set_node_style(graph, it->rnode, "BorderColor", "#1a1a1a");
        Rnode_graph_set_node_style(graph, it->rnode, "Glow", "0");
        Rnode_graph_set_node_color(graph, it->rnode, 0.01f, 0.01f, 0.01f);
        Rnode_graph_set_node_badge_color(graph, it->rnode, 0.02f, 0.02f, 0.02f);
    }

    if (it->out_pin > 0) {
        bool out_in_chain = false;
        if (it->highlighted) {
            for (size_t j = 0; j < ctx->total_items; j++) {
                if (ctx->items[j].highlighted && ctx->items[j].parent_id == it->id) {
                    out_in_chain = true;
                    break;
                }
            }
        }
        if (out_in_chain) {
            Rnode_graph_set_pin_emphasis(graph, it->out_pin, 1);
            Rnode_graph_set_pin_style(graph, it->out_pin, "Color", "#ffffff");
            Rnode_graph_set_pin_style(graph, it->out_pin, "Glow", "1");
        } else {
            Rnode_graph_set_pin_emphasis(graph, it->out_pin, -1);
            Rnode_graph_set_pin_style(graph, it->out_pin, "Color", "#222222");
            Rnode_graph_set_pin_style(graph, it->out_pin, "Glow", "0");
        }
    }

    if (it->in_pin > 0) {
        bool in_in_chain = (it->highlighted && it->parent_idx >= 0 && ctx->items[it->parent_idx].highlighted != 0);
        if (in_in_chain) {
            Rnode_graph_set_pin_emphasis(graph, it->in_pin, 1);
            Rnode_graph_set_pin_style(graph, it->in_pin, "Color", "#ffffff");
            Rnode_graph_set_pin_style(graph, it->in_pin, "Glow", "1");
        } else {
            Rnode_graph_set_pin_emphasis(graph, it->in_pin, -1);
            Rnode_graph_set_pin_style(graph, it->in_pin, "Color", "#222222");
            Rnode_graph_set_pin_style(graph, it->in_pin, "Glow", "0");
        }
    }
}

static void apply_chain_highlight(Rid graph, artex_gui_context_t *ctx, int active_rnode, bool immediate_only) {
    if (!ctx || ctx->total_items == 0) return;
    artex_gui_item_t *items = ctx->items;
    size_t total = ctx->total_items;

    if (active_rnode == 0) {
        if (!immediate_only) {
            ctx->selected_rnode = 0;
            ctx->selected_id = 0;
            g_context_rnode = 0;
        }
        ctx->hovered_rnode = 0;
        ctx->hovered_id = 0;
        for (size_t i = 0; i < total; i++) {
            items[i].highlighted = 1;
            if (items[i].rnode == 0) continue;
            Rnode_graph_set_node_active(graph, items[i].rnode, 0);
            Rnode_graph_set_node_color(graph, items[i].rnode, items[i].orig_r, items[i].orig_g, items[i].orig_b);
            Rnode_graph_set_node_badge_color(graph, items[i].rnode, items[i].orig_badge_r, items[i].orig_badge_g, items[i].orig_badge_b);
            Rnode_graph_set_node_style(graph, items[i].rnode, "BorderColor", get_glow_border_color(items[i].glow_type));
            Rnode_graph_set_node_style(graph, items[i].rnode, "Glow", (items[i].glow_type != ARTEX_GLOW_NONE) ? "1" : "0");
            Rnode_graph_set_node_active_color(graph, items[i].rnode, items[i].glow_r, items[i].glow_g, items[i].glow_b);
            if (items[i].out_pin > 0) {
                Rnode_graph_set_pin_emphasis(graph, items[i].out_pin, 0);
                Rnode_graph_set_pin_style(graph, items[i].out_pin, "Color", "#ffffff");
                Rnode_graph_set_pin_style(graph, items[i].out_pin, "Glow", "0");
            }
            if (items[i].in_pin > 0) {
                Rnode_graph_set_pin_emphasis(graph, items[i].in_pin, 0);
                Rnode_graph_set_pin_style(graph, items[i].in_pin, "Color", "#ffffff");
                Rnode_graph_set_pin_style(graph, items[i].in_pin, "Glow", "0");
            }
        }
        return;
    }

    uint8_t *in_chain = (uint8_t *)calloc(total, sizeof(uint8_t));
    if (!in_chain) return;

    int active_idx = -1;
    for (size_t i = 0; i < total; i++) {
        if (items[i].rnode == active_rnode) {
            active_idx = (int)i;
            in_chain[i] = 1;
            break;
        }
    }
    if (active_idx == -1) { free(in_chain); return; }

    if (immediate_only) {
        uint32_t active_pid = items[active_idx].parent_id;
        uint32_t active_id = items[active_idx].id;
        for (size_t i = 0; i < total; i++) {
            if ((active_pid != 0 && items[i].id == active_pid) || (items[i].parent_id == active_id)) {
                in_chain[i] = 1;
            }
        }
    } else {
        int cur_p = items[active_idx].parent_idx;
        while (cur_p >= 0 && (size_t)cur_p < total && !in_chain[cur_p]) {
            in_chain[cur_p] = 1;
            cur_p = items[cur_p].parent_idx;
        }
        bool changed = true;
        while (changed) {
            changed = false;
            for (size_t i = 0; i < total; i++) {
                if (in_chain[i]) continue;
                int p = items[i].parent_idx;
                if (p >= 0 && in_chain[p]) {
                    in_chain[i] = 1;
                    changed = true;
                }
            }
        }
    }

    if (immediate_only) {
        ctx->hovered_rnode = active_rnode;
        ctx->hovered_id = items[active_idx].id;
    } else {
        ctx->selected_rnode = active_rnode;
        ctx->selected_id = items[active_idx].id;
    }

    for (size_t i = 0; i < total; i++) items[i].highlighted = in_chain[i];
    for (size_t i = 0; i < total; i++) {
        if (items[i].rnode != 0) apply_item_visuals(graph, ctx, i);
    }
    free(in_chain);
}

void artex_gui_highlight_chain(Rid graph, artex_gui_context_t *ctx, int selected_rnode) {
    if (ctx) ctx->selected_rnode = selected_rnode;
    apply_chain_highlight(graph, ctx, selected_rnode, false);
}

void artex_gui_highlight_immediate(Rid graph, artex_gui_context_t *ctx, int hovered_rnode) {
    g_hovered_rnode = hovered_rnode;
    apply_chain_highlight(graph, ctx, hovered_rnode, true);
}

static void on_selection_callback(Rid graph, int item, void *user_data) {
    artex_gui_context_t *ctx = (artex_gui_context_t *)user_data;
    if (!ctx) return;
    if (item == 0 || item == ctx->selected_rnode) {
        ctx->selected_rnode = 0;
        ctx->selected_id = 0;
        g_context_rnode = 0;
        artex_gui_highlight_chain(graph, ctx, 0);
    } else {
        ctx->selected_rnode = item;
        artex_gui_item_t *it = find_item_by_rnode(item);
        ctx->selected_id = it ? it->id : 0;
        g_context_rnode = item;
        artex_gui_highlight_chain(graph, ctx, item);
    }
    artex_gui_update_render_distance(graph);
}

int artex_gui_handle_event(Rid widget, const REvent *event, void *user_data) {
    (void)user_data;
    if (!event || !g_gui_ctx) return R_FALSE;
    if (event->type == R_EVENT_KEY_DOWN) {
        if (artex_gui_handle_key(widget, event->key, event->modifiers)) return R_TRUE;
    }
    if (event->type == R_EVENT_MOUSE_LEAVE) {
        if (g_gui_ctx->selected_id == 0 && (g_hovered_rnode != 0 || g_gui_ctx->hovered_rnode != 0)) {
            g_hovered_rnode = 0;
            g_gui_ctx->hovered_rnode = 0;
            g_gui_ctx->hovered_id = 0;
            artex_gui_highlight_immediate(widget, g_gui_ctx, 0);
        }
        return R_FALSE;
    }
    if (event->type == R_EVENT_MOUSE_MOVE) {
        if (g_gui_ctx->selected_id != 0) return R_FALSE;
        int node = Rnode_graph_get_node_at(widget, event->local_x, event->local_y);
        if (node != g_hovered_rnode) {
            g_hovered_rnode = node;
            g_gui_ctx->hovered_rnode = node;
            artex_gui_item_t *it = find_item_by_rnode(node);
            g_gui_ctx->hovered_id = it ? it->id : 0;
            artex_gui_highlight_immediate(widget, g_gui_ctx, node);
        }
        return R_FALSE;
    }
    return R_FALSE;
}

void artex_gui_select_node(Rid graph, int rnode) {
    if (!g_gui_ctx || rnode == 0) return;
    g_gui_ctx->selected_rnode = rnode;
    artex_gui_item_t *it = find_item_by_rnode(rnode);
    g_gui_ctx->selected_id = it ? it->id : 0;
    g_context_rnode = rnode;
    Rnode_graph_select_node(graph, rnode, 0);
    artex_gui_highlight_chain(graph, g_gui_ctx, rnode);
    artex_gui_update_render_distance(graph);
}

artex_gui_context_t *artex_gui_get_context(void) { return g_gui_ctx; }

void artex_gui_cleanup_context(void) {
    g_hovered_rnode = 0;
    g_context_rnode = 0;
    g_find_active = false;
    g_find_len = 0;
    g_find_buf[0] = '\0';
    g_find_label = R_INVALID_ID;
    if (g_gui_ctx) {
        free(g_gui_ctx->items);
        free(g_gui_ctx);
        g_gui_ctx = NULL;
    }
}

static bool is_in_reach(uint32_t id, const uint32_t *arr, size_t count, uint32_t focus_id) {
    if (focus_id == 0) return true;
    for (size_t i = 0; i < count; i++) {
        if (arr[i] == id) return true;
    }
    return false;
}

static bool format_item_card(const artex_gui_item_t *item, const artex_db_t *db,
                             char *title_out, size_t title_sz,
                             char *badge_out, size_t badge_sz,
                             char *wrapped_out, size_t wrapped_sz) {
    if (!item || !db) return false;
    if (item->item_kind == ARTEX_GUI_ITEM_EXP_NODE && item->state_index < db->node_count) {
        const artex_exp_node_t *n = &db->nodes[item->state_index];
        char prefix[64];
        if (strcmp(n->kind, "intent") == 0) {
            snprintf(prefix, sizeof(prefix), "[intent P%d]", n->priority);
        } else {
            snprintf(prefix, sizeof(prefix), "[%s]", n->kind);
        }
        format_card_title(title_out, title_sz, prefix, n->summary, 45);
        if (n->severity[0]) {
            snprintf(badge_out, badge_sz, "#%lld [%s/%s]", (long long)n->id, n->state, n->severity);
        } else {
            snprintf(badge_out, badge_sz, "#%lld [%s]", (long long)n->id, n->state);
        }

        char raw_detail[5120];
        snprintf(raw_detail, sizeof(raw_detail), "%s%s%s%s%s%s%s\nTask #%lld | Created: %s\nUpdated: %s",
                 n->summary,
                 n->detail[0] ? "\n" : "",
                 n->detail[0] ? n->detail : "",
                 n->blocked_reason[0] ? "\nReason: " : "",
                 n->blocked_reason[0] ? n->blocked_reason : "",
                 n->poc[0] ? "\nPoC: " : "",
                 n->poc[0] ? n->poc : "",
                 (long long)n->exploration_id,
                 n->created_at[0] ? n->created_at : "-",
                 n->updated_at[0] ? n->updated_at : "-");
        wrap_text(raw_detail, wrapped_out, wrapped_sz, 48);
        return true;
    }

    if (item->item_kind == ARTEX_GUI_ITEM_ASSET && item->state_index < db->asset_count) {
        const artex_asset_t *a = &db->assets[item->state_index];
        char prefix[64];
        snprintf(prefix, sizeof(prefix), "[asset:%s]", a->type);
        const char *label = a->url[0] ? a->url : (a->domain[0] ? a->domain : a->ip);
        format_card_title(title_out, title_sz, prefix, label, 45);
        snprintf(badge_out, badge_sz, "#A%lld", (long long)a->id);

        char raw_detail[1024];
        snprintf(raw_detail, sizeof(raw_detail), "Type: %s\nDomain: %s\nIP: %s%s%s\nLast seen: %s",
                 a->type, a->domain[0] ? a->domain : "-", a->ip[0] ? a->ip : "-",
                 a->url[0] ? "\nURL: " : "", a->url[0] ? a->url : "",
                 a->last_seen[0] ? a->last_seen : "-");
        wrap_text(raw_detail, wrapped_out, wrapped_sz, 48);
        return true;
    }
    return false;
}

static void estimate_card_size(const char *title, const char *wrapped, float *out_w, float *out_h) {
    size_t max_chars = title ? strlen(title) : 0;
    size_t lines = 1;
    size_t cur_len = 0;

    if (wrapped && wrapped[0] != '\0') {
        for (const char *p = wrapped; *p != '\0'; p++) {
            if (*p == '\n') {
                if (cur_len > max_chars) max_chars = cur_len;
                cur_len = 0;
                lines++;
            } else {
                cur_len++;
            }
        }
        if (cur_len > max_chars) max_chars = cur_len;
    }

    float w = (float)max_chars * 7.5f + 44.0f;
    if (w < 240.0f) w = 240.0f;
    float h = 96.0f + (float)(lines > 1 ? lines - 1 : 0) * 18.0f;
    if (h < 80.0f) h = 80.0f;

    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
}

static int materialize_item(Rid graph, artex_gui_context_t *ctx, size_t idx) {
    if (!ctx || idx >= ctx->total_items || !g_current_db) return 0;
    artex_gui_item_t *it = &ctx->items[idx];
    if (it->rnode != 0) return it->rnode;

    char title[180], badge[96], wrapped[5200];
    if (!format_item_card(it, g_current_db, title, sizeof(title), badge, sizeof(badge), wrapped, sizeof(wrapped))) {
        return 0;
    }

    int rn = Rnode_graph_add_node(graph, title, it->x, it->y);
    if (rn == 0) return 0;

    Rnode_graph_set_node_badge(graph, rn, badge);
    it->rnode = rn;
    if (it->parent_id != 0) {
        it->in_pin = Rnode_graph_add_input(graph, rn, "in", "flow");
    } else {
        it->in_pin = 0;
    }
    it->out_pin = Rnode_graph_add_output(graph, rn, "out", "flow");

    Rid lbl = Rlabel_create(wrapped);
    Rnode_graph_set_node_content(graph, rn, lbl);
    Rnode_graph_set_node_shown(graph, rn);

    if (ctx->selected_id != 0 && it->id == ctx->selected_id) {
        ctx->selected_rnode = rn;
        Rnode_graph_select_node(graph, rn, 0);
    }
    if (ctx->hovered_id != 0 && it->id == ctx->hovered_id) {
        ctx->hovered_rnode = rn;
        g_hovered_rnode = rn;
    }

    apply_item_visuals(graph, ctx, idx);
    return rn;
}

static void connect_links_for_item(Rid graph, artex_gui_context_t *ctx, size_t idx) {
    if (!ctx || idx >= ctx->total_items) return;
    artex_gui_item_t *it = &ctx->items[idx];
    if (it->rnode == 0) return;

    if (it->parent_idx >= 0 && (size_t)it->parent_idx < ctx->total_items) {
        artex_gui_item_t *p = &ctx->items[it->parent_idx];
        if (p->rnode != 0 && p->out_pin > 0 && it->in_pin > 0) {
            int link = Rnode_graph_connect(graph, p->out_pin, it->in_pin);
            if (link > 0) Rnode_graph_set_link_shown(graph, link);
        }
    }
    for (size_t c = 0; c < ctx->total_items; c++) {
        if (ctx->items[c].parent_idx == (int)idx && ctx->items[c].rnode != 0 &&
            it->out_pin > 0 && ctx->items[c].in_pin > 0) {
            int link = Rnode_graph_connect(graph, it->out_pin, ctx->items[c].in_pin);
            if (link > 0) Rnode_graph_set_link_shown(graph, link);
        }
    }
}

static float aabb_distance_to_point(float px, float py, float x, float y, float w, float h) {
    float dx = 0.0f;
    if (px < x) dx = x - px;
    else if (px > x + w) dx = px - (x + w);
    float dy = 0.0f;
    if (py < y) dy = y - py;
    else if (py > y + h) dy = py - (y + h);
    return sqrtf(dx * dx + dy * dy);
}

int artex_gui_update_render_distance(Rid graph) {
    if (graph == R_INVALID_ID) graph = g_current_graph;
    if (graph == R_INVALID_ID || !g_gui_ctx || g_gui_ctx->total_items == 0) return 0;

    float cx = 0.0f, cy = 0.0f, zoom = 1.0f;
    Rnode_graph_get_view(graph, &cx, &cy, &zoom);
    if (zoom <= 0.0f) zoom = 1.0f;

    float wx = 0.0f, wy = 0.0f, vw = 0.0f, vh = 0.0f;
    Rwidget_get_rect(graph, &wx, &wy, &vw, &vh);
    if (vw <= 0.0f) vw = 1200.0f;
    if (vh <= 0.0f) vh = 800.0f;

    if (g_gui_ctx->has_culled &&
        g_gui_ctx->last_cull_selected_id == g_gui_ctx->selected_id &&
        fabsf(cx - g_gui_ctx->last_cull_cx) < 1.0f &&
        fabsf(cy - g_gui_ctx->last_cull_cy) < 1.0f &&
        fabsf(zoom - g_gui_ctx->last_cull_zoom) < 0.001f &&
        fabsf(vw - g_gui_ctx->last_cull_vw) < 1.0f &&
        fabsf(vh - g_gui_ctx->last_cull_vh) < 1.0f) {
        return (int)artex_gui_get_rendered_node_count();
    }

    bool use_hysteresis = g_gui_ctx->has_culled;
    g_gui_ctx->last_cull_cx = cx;
    g_gui_ctx->last_cull_cy = cy;
    g_gui_ctx->last_cull_zoom = zoom;
    g_gui_ctx->last_cull_vw = vw;
    g_gui_ctx->last_cull_vh = vh;
    g_gui_ctx->last_cull_selected_id = g_gui_ctx->selected_id;
    g_gui_ctx->has_culled = true;

    size_t total = g_gui_ctx->total_items;
    artex_gui_item_t *items = g_gui_ctx->items;

    uint8_t *newly_added = (uint8_t *)calloc(total, sizeof(uint8_t));
    if (!newly_added) return 0;

    float enter_dist = g_render_distance;
    float exit_dist = use_hysteresis ? (g_render_distance * 1.15f) : g_render_distance;

    int focus_idx = -1;
    uint32_t focus_node_id = 0;
    uint32_t focus_parent_id = 0;
    if (enter_dist > 0.0f && g_gui_ctx->selected_id != 0) {
        int s_idx = find_item_idx_by_id(g_gui_ctx->selected_id);
        if (s_idx >= 0) {
            float s_dist = aabb_distance_to_point(cx, cy, items[s_idx].x, items[s_idx].y, items[s_idx].w, items[s_idx].h);
            float s_limit = (items[s_idx].rnode != 0) ? exit_dist : enter_dist;
            if (s_dist <= s_limit || g_camera_anim.active) {
                focus_idx = s_idx;
                focus_node_id = items[s_idx].id;
                focus_parent_id = items[s_idx].parent_id;
            }
        }
    }

    for (size_t i = 0; i < total; i++) {
        bool keep = true;
        if (enter_dist > 0.0f) {
            bool keep_focus_1hop = false;
            if (focus_idx >= 0) {
                if ((int)i == focus_idx ||
                    (focus_parent_id != 0 && items[i].id == focus_parent_id) ||
                    items[i].parent_id == focus_node_id) {
                    keep_focus_1hop = true;
                }
            }
            if (!keep_focus_1hop) {
                float dist = aabb_distance_to_point(cx, cy, items[i].x, items[i].y, items[i].w, items[i].h);
                float limit = (items[i].rnode != 0) ? exit_dist : enter_dist;
                keep = (dist <= limit);
            }
        }

        if (keep && items[i].rnode == 0) {
            if (materialize_item(graph, g_gui_ctx, i) != 0) newly_added[i] = 1;
        } else if (!keep && items[i].rnode != 0) {
            int old_rn = items[i].rnode;
            Rnode_graph_remove_node(graph, old_rn);
            if (g_gui_ctx->selected_rnode == old_rn) g_gui_ctx->selected_rnode = 0;
            if (g_gui_ctx->hovered_rnode == old_rn) g_gui_ctx->hovered_rnode = 0;
            if (g_hovered_rnode == old_rn) g_hovered_rnode = 0;
            if (g_context_rnode == old_rn) g_context_rnode = 0;
            items[i].rnode = 0;
            items[i].in_pin = 0;
            items[i].out_pin = 0;
        }
    }

    for (size_t i = 0; i < total; i++) {
        if (items[i].rnode == 0 || items[i].parent_idx < 0) continue;
        size_t p = (size_t)items[i].parent_idx;
        if (p < total && items[p].rnode != 0 && (newly_added[i] || newly_added[p])) {
            if (items[p].out_pin > 0 && items[i].in_pin > 0) {
                int link = Rnode_graph_connect(graph, items[p].out_pin, items[i].in_pin);
                if (link > 0) Rnode_graph_set_link_shown(graph, link);
            }
        }
    }

    free(newly_added);
    return (int)artex_gui_get_rendered_node_count();
}

static uint32_t resolve_node_parent_id(const artex_db_t *db, int64_t node_id, int64_t exp_id) {
    /* Primary parent from exploration_edges (src -> dst) */
    for (size_t i = 0; i < db->edge_count; i++) {
        if (db->edges[i].dst_id == node_id) {
            return (uint32_t)db->edges[i].src_id;
        }
    }
    /* Fallback: attach to begin node of the same exploration if not a begin node itself */
    for (size_t i = 0; i < db->node_count; i++) {
        if (db->nodes[i].exploration_id == exp_id && strcmp(db->nodes[i].kind, "begin") == 0 &&
            db->nodes[i].id != node_id) {
            return (uint32_t)db->nodes[i].id;
        }
    }
    return 0;
}

int artex_gui_build_dag(Rid graph, artex_db_t *db) {
    if (!db || graph == R_INVALID_ID) return 0;

    pthread_rwlock_rdlock(&db->lock);

    /* Collect matching exploration nodes + anchored assets */
    size_t raw_nodes = 0;
    for (size_t i = 0; i < db->node_count; i++) {
        if (g_task_filter > 0 && db->nodes[i].exploration_id != g_task_filter) continue;
        raw_nodes++;
    }
    if (raw_nodes == 0) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }

    /* Build temporary parent table for reachability when g_focus_id != 0 */
    uint32_t reachable[2048];
    size_t reach_count = 0;
    if (g_focus_id != 0) {
        reachable[reach_count++] = g_focus_id;
        for (int pass = 0; pass < 32; pass++) {
            bool added = false;
            for (size_t i = 0; i < db->node_count; i++) {
                if (g_task_filter > 0 && db->nodes[i].exploration_id != g_task_filter) continue;
                uint32_t id = (uint32_t)db->nodes[i].id;
                uint32_t pid = resolve_node_parent_id(db, db->nodes[i].id, db->nodes[i].exploration_id);
                if (is_in_reach(id, reachable, reach_count, g_focus_id)) continue;
                if (pid != 0 && is_in_reach(pid, reachable, reach_count, g_focus_id)) {
                    if (reach_count < 2048) { reachable[reach_count++] = id; added = true; }
                }
            }
            if (!added) break;
        }
    }

    size_t matching = 0;
    for (size_t i = 0; i < db->node_count; i++) {
        if (g_task_filter > 0 && db->nodes[i].exploration_id != g_task_filter) continue;
        if (is_in_reach((uint32_t)db->nodes[i].id, reachable, reach_count, g_focus_id)) matching++;
    }
    if (matching == 0) {
        g_focus_id = 0;
        matching = raw_nodes;
    }

    /* Also count anchored assets attached to visible exploration nodes */
    size_t anchor_assets = 0;
    for (size_t a = 0; a < db->anchor_count; a++) {
        if (is_in_reach((uint32_t)db->anchors[a].node_id, reachable, reach_count, g_focus_id)) {
            anchor_assets++;
        }
    }

    size_t total_items = matching + anchor_assets;
    if (g_gui_ctx) artex_gui_cleanup_context();

    g_current_graph = graph;
    g_current_db = db;

    g_gui_ctx = (artex_gui_context_t *)calloc(1, sizeof(artex_gui_context_t));
    if (!g_gui_ctx) { pthread_rwlock_unlock(&db->lock); return 0; }

    g_gui_ctx->graph = graph;
    g_gui_ctx->total_items = total_items;
    g_gui_ctx->items = (artex_gui_item_t *)calloc(total_items, sizeof(artex_gui_item_t));
    if (!g_gui_ctx->items) {
        free(g_gui_ctx);
        g_gui_ctx = NULL;
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }

    artex_gui_item_t *items = g_gui_ctx->items;
    size_t idx = 0;

    for (size_t i = 0; i < db->node_count; i++) {
        const artex_exp_node_t *n = &db->nodes[i];
        if (g_task_filter > 0 && n->exploration_id != g_task_filter) continue;
        if (!is_in_reach((uint32_t)n->id, reachable, reach_count, g_focus_id)) continue;

        items[idx].id = (uint32_t)n->id;
        items[idx].raw_id = n->id;
        items[idx].parent_id = ((uint32_t)n->id == g_focus_id) ? 0 : resolve_node_parent_id(db, n->id, n->exploration_id);
        items[idx].parent_idx = -1;
        items[idx].item_kind = ARTEX_GUI_ITEM_EXP_NODE;
        items[idx].state_index = i;
        items[idx].depth = (items[idx].parent_id == 0) ? 0 : 1;
        items[idx].highlighted = 1;
        if (strcmp(n->kind, "begin") == 0) {
            items[idx].orig_r = 0.0f; items[idx].orig_g = 0.0f; items[idx].orig_b = 0.0f;
            items[idx].orig_badge_r = 0.0f; items[idx].orig_badge_g = 0.0f; items[idx].orig_badge_b = 0.0f;
        } else if (strcmp(n->kind, "intent") == 0) {
            items[idx].orig_r = 0.05f; items[idx].orig_g = 0.05f; items[idx].orig_b = 0.05f;
            items[idx].orig_badge_r = 0.10f; items[idx].orig_badge_g = 0.10f; items[idx].orig_badge_b = 0.10f;
        } else {
            items[idx].orig_r = 0.08f; items[idx].orig_g = 0.08f; items[idx].orig_b = 0.08f;
            items[idx].orig_badge_r = 0.12f; items[idx].orig_badge_g = 0.12f; items[idx].orig_badge_b = 0.12f;
        }
        idx++;
    }

    for (size_t a = 0; a < db->anchor_count && idx < total_items; a++) {
        uint32_t pid = (uint32_t)db->anchors[a].node_id;
        if (!is_in_reach(pid, reachable, reach_count, g_focus_id)) continue;
        size_t aidx = 0;
        bool afound = false;
        for (size_t j = 0; j < db->asset_count; j++) {
            if (db->assets[j].id == db->anchors[a].asset_id) { aidx = j; afound = true; break; }
        }
        if (!afound) continue;
        items[idx].id = (uint32_t)(1000000U + db->assets[aidx].id);
        items[idx].raw_id = db->assets[aidx].id;
        items[idx].parent_id = pid;
        items[idx].parent_idx = -1;
        items[idx].item_kind = ARTEX_GUI_ITEM_ASSET;
        items[idx].state_index = aidx;
        items[idx].depth = 2;
        items[idx].highlighted = 1;
        items[idx].orig_r = 0.03f; items[idx].orig_g = 0.06f; items[idx].orig_b = 0.07f;
        items[idx].orig_badge_r = 0.08f; items[idx].orig_badge_g = 0.12f; items[idx].orig_badge_b = 0.14f;
        idx++;
    }
    g_gui_ctx->total_items = idx;
    total_items = idx;

    for (size_t i = 0; i < total_items; i++) {
        uint32_t pid = items[i].parent_id;
        if (pid == 0) continue;
        for (size_t j = 0; j < total_items; j++) {
            if (items[j].id == pid) {
                items[i].parent_idx = (int)j;
                break;
            }
        }
    }

    for (int iter = 0; iter < 30; iter++) {
        bool changed = false;
        for (size_t i = 0; i < total_items; i++) {
            int p = items[i].parent_idx;
            if (p >= 0 && items[i].depth <= items[p].depth) {
                items[i].depth = items[p].depth + 1;
                changed = true;
            }
        }
        if (!changed) break;
    }

    compute_semantic_glows(items, total_items, db);

    Rnode_graph_set_type_color(graph, "flow", 1.0f, 1.0f, 1.0f);
    Rnode_graph_set_type_style(graph, "flow", "LinkShape", "Step");

    int max_depth = 0;
    for (size_t i = 0; i < total_items; i++) {
        char title[180], badge[96], wrapped[5200];
        if (format_item_card(&items[i], db, title, sizeof(title), badge, sizeof(badge), wrapped, sizeof(wrapped))) {
            estimate_card_size(title, wrapped, &items[i].w, &items[i].h);
        } else {
            items[i].w = 240.0f;
            items[i].h = 100.0f;
        }
        if (items[i].depth > max_depth) max_depth = items[i].depth;
    }

    pthread_rwlock_unlock(&db->lock);

    const float SIBLING_MIN_GAP_Y = 28.0f;
    const float SIBLING_MIN_GAP_X = 36.0f;

    if (g_vertical_view) {
        float row_max_h[64];
        for (int d = 0; d < 64; d++) row_max_h[d] = 100.0f;
        for (size_t i = 0; i < total_items; i++) {
            int d = items[i].depth < 64 ? items[i].depth : 63;
            if (items[i].h > row_max_h[d]) row_max_h[d] = items[i].h;
        }
        float row_y[64], cur_y = 50.0f;
        for (int d = 0; d <= max_depth && d < 64; d++) {
            row_y[d] = cur_y;
            cur_y += row_max_h[d] + 70.0f;
        }
        for (int d = 0; d <= max_depth && d < 64; d++) {
            float cur_x = 40.0f;
            int last_placed = -1;
            for (size_t i = 0; i < total_items; i++) {
                if (items[i].depth != d) continue;
                float target_x = cur_x;
                int p = items[i].parent_idx;
                if (p >= 0) {
                    float pref_x = items[p].x + items[p].w * 0.5f - items[i].w * 0.5f;
                    if (pref_x > target_x) target_x = pref_x;
                }
                if (last_placed != -1 && items[i].parent_id != 0 && items[i].parent_id == items[last_placed].parent_id) {
                    float smin = items[last_placed].x + items[last_placed].w + SIBLING_MIN_GAP_X;
                    if (target_x < smin) target_x = smin;
                }
                items[i].x = target_x;
                items[i].y = row_y[d];
                cur_x = items[i].x + items[i].w + 30.0f;
                last_placed = (int)i;
            }
        }
    } else {
        float col_max_w[64];
        for (int d = 0; d < 64; d++) col_max_w[d] = 240.0f;
        for (size_t i = 0; i < total_items; i++) {
            int d = items[i].depth < 64 ? items[i].depth : 63;
            if (items[i].w > col_max_w[d]) col_max_w[d] = items[i].w;
        }
        float col_x[64], cur_x = 40.0f;
        for (int d = 0; d <= max_depth && d < 64; d++) {
            col_x[d] = cur_x;
            cur_x += col_max_w[d] + 60.0f;
        }
        for (int d = 0; d <= max_depth && d < 64; d++) {
            float cur_y = 50.0f;
            int last_placed = -1;
            for (size_t i = 0; i < total_items; i++) {
                if (items[i].depth != d) continue;
                float target_y = cur_y;
                int p = items[i].parent_idx;
                if (p >= 0) {
                    float pref_y = items[p].y + items[p].h * 0.5f - items[i].h * 0.5f;
                    if (pref_y > target_y) target_y = pref_y;
                }
                if (last_placed != -1 && items[i].parent_id != 0 && items[i].parent_id == items[last_placed].parent_id) {
                    float smin = items[last_placed].y + items[last_placed].h + SIBLING_MIN_GAP_Y;
                    if (target_y < smin) target_y = smin;
                }
                items[i].x = col_x[d];
                items[i].y = target_y;
                cur_y = items[i].y + items[i].h + 24.0f;
                last_placed = (int)i;
            }
        }
    }

    artex_gui_update_render_distance(graph);
    Rnode_graph_set_selection_callback(graph, on_selection_callback, g_gui_ctx);
    Rwidget_set_event_callback(graph, artex_gui_handle_event, NULL);

    return Rnode_graph_get_link_count(graph);
}

static int on_window_event(Rid window, const REvent *event, void *user_data) {
    (void)window;
    Rid graph = (Rid)(uintptr_t)user_data;
    if (!event) return R_FALSE;
    if (event->type == R_EVENT_KEY_DOWN) {
        if (artex_gui_handle_key(graph, event->key, event->modifiers)) return R_TRUE;
    }
    return R_FALSE;
}

int artex_gui_run(artex_db_t *db) {
    if (!db) return 1;

    bool is_headless = false;
    if (!Rinit(R_BACKEND_DEFAULT)) {
        RInitDesc desc;
        memset(&desc, 0, sizeof(desc));
        desc.headless = R_TRUE;
        desc.backend = R_BACKEND_NULL;
        if (!Rinit_ex(&desc)) {
            const char *detail = NULL;
            RError err = Rerror_get_last(&detail, NULL);
            fprintf(stderr, "[artex-gui] Raven initialization failed: %s (%s)\n",
                    Rerror_to_string(err), detail ? detail : "no detail");
            return 1;
        }
        is_headless = true;
    }

    Rtheme_set_dark(R_FALSE);

    Rid graph = Rnode_graph_create();
    Rnode_graph_set_grid_visible(graph, R_TRUE);
    Rnode_graph_set_flow_visible(graph, R_TRUE);
    Rnode_graph_set_read_only(graph, R_TRUE);
    Rnode_graph_set_type_color(graph, "flow", 1.0f, 1.0f, 1.0f);
    Rnode_graph_set_type_style(graph, "flow", "LinkShape", "Step");

    artex_gui_build_dag(graph, db);
    Rnode_graph_frame_all(graph);
    artex_gui_update_render_distance(graph);
    int total_links = Rnode_graph_get_link_count(graph);

    if (is_headless) {
        printf("[artex-gui] Headless mode: %d/%zu nodes, %d links rendered (render_distance=%.0f).\n",
               Rnode_graph_get_node_count(graph),
               g_gui_ctx ? g_gui_ctx->total_items : (size_t)0,
               total_links,
               (double)g_render_distance);
        artex_gui_cleanup_context();
        Rshutdown();
        return 0;
    }

    Rid window = Rwindow_create("ARTEX // Dual-Graph Flow Explorer (Read-Only)", 1200, 800, R_WINDOW_DEFAULT);
    Rid root_overlay = artex_gui_create_find_overlay(graph);
    Rwindow_set_content(window, root_overlay);
    artex_gui_create_context_menu(window, graph, db);
    Rwindow_set_event_hook(window, on_window_event, (void *)(uintptr_t)graph);

    uint64_t last_rev = artex_db_revision(db);
    struct stat st_buf;
    time_t last_mtime = 0;
    off_t last_size = 0;
    if (db->journal_path[0] && stat(db->journal_path, &st_buf) == 0) {
        last_mtime = st_buf.st_mtime;
        last_size = st_buf.st_size;
    }
    struct timespec last_frame_ts;
    clock_gettime(CLOCK_MONOTONIC, &last_frame_ts);

    while (Rwait_frame(g_camera_anim.active ? 0.016 : 0.05)) {
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        double dt = (double)(now_ts.tv_sec - last_frame_ts.tv_sec) +
                    (double)(now_ts.tv_nsec - last_frame_ts.tv_nsec) / 1e9;
        last_frame_ts = now_ts;

        if (g_camera_anim.active) {
            if (dt <= 0.0 || dt > 0.1) dt = 0.016;
            artex_gui_update_animation((float)dt);
        } else {
            artex_gui_update_render_distance(graph);
        }

        if (db->journal_path[0] && stat(db->journal_path, &st_buf) == 0) {
            if (st_buf.st_mtime != last_mtime || st_buf.st_size != last_size) {
                last_mtime = st_buf.st_mtime;
                last_size = st_buf.st_size;
                artex_db_reload(db);
            }
        }

        uint64_t cur_rev = artex_db_revision(db);
        if (cur_rev != last_rev) {
            last_rev = cur_rev;
            artex_gui_reload_preserving_zoom(graph, db);
        }
    }

    artex_gui_cleanup_context();
    Rshutdown();
    return 0;
}
