use super::*;
use crate::perf_monitor::{self, format_mem_mb, format_rate_bps, HISTORY_LEN};

const HUD_W: f32 = 262.0;
const HUD_H: f32 = 224.0;
const HUD_PAD: f32 = 12.0;
const CHART_H_FRAME: f32 = 38.0;
const CHART_H_DUAL: f32 = 40.0;

impl AppUi {
    /// Renders the lightweight click-through top-right AM-Light-only performance monitor HUD.
    /// Zero Liquid Glass passes, zero heap allocations, zero hit regions.
    pub(in crate::app_ui) fn draw_perf_monitor_hud(&self, r: &mut D2DRenderer, win_rect: RectF) {
        if !self.settings.perf_monitor_overlay_enabled {
            return;
        }
        if self.minimal_mode && win_rect.w < 360.0 {
            return;
        }
        if win_rect.w < HUD_W + 24.0 || win_rect.h < HUD_H + 56.0 {
            return;
        }

        let snap = perf_monitor::snapshot();
        let x = (win_rect.right() - HUD_W - 14.0).max(win_rect.x + 8.0);
        let y = (win_rect.y + 46.0).min((win_rect.bottom() - HUD_H - 12.0).max(win_rect.y + 8.0));
        let card = RectF::new(x, y, HUD_W, HUD_H);
        let chart_w = HUD_W - HUD_PAD * 2.0;

        // Matte translucent dark HUD card (no blur/glass shader overhead)
        r.fill_rounded_rect(card, 12.0, Color::rgba(14, 16, 22, 0.88));
        r.stroke_rounded_rect(
            card.inset(0.5, 0.5),
            11.5,
            Color::rgba(255, 255, 255, 0.13),
            1.0,
        );

        let cur = snap.latest;
        let budget = if cur.frame_budget_ms > 0.1 {
            cur.frame_budget_ms
        } else {
            16.67
        };
        let frame_col = if cur.frame_ms_peak > budget * 1.25 {
            Color::rgb(248, 113, 113) // red
        } else if cur.frame_ms_peak > budget * 0.90 {
            Color::rgb(251, 191, 36) // amber
        } else {
            Color::rgb(52, 211, 153) // emerald
        };
        let col_cpu = Color::rgb(56, 189, 248); // cyan
        let col_gpu = Color::rgb(251, 146, 60); // amber-orange
        let col_disk = Color::rgb(52, 211, 153); // emerald
        let col_net = Color::rgb(167, 139, 250); // violet
        let txt_hi = Color::rgba(244, 246, 250, 0.96);
        let txt_mid = Color::rgba(190, 198, 214, 0.82);
        let grid_col = Color::rgba(255, 255, 255, 0.08);
        let bg_plot = Color::rgba(255, 255, 255, 0.035);

        let mut cy = card.y + 9.0;

        // 1. Header + Frame Time Peak Sparkline
        r.fill_rounded_rect(RectF::new(card.x + HUD_PAD, cy + 4.5, 6.0, 6.0), 3.0, frame_col);
        r.draw_mono_text(
            "AM-Light",
            RectF::new(card.x + HUD_PAD + 10.0, cy, 72.0, 15.0),
            10.5,
            700,
            txt_hi,
            TextAlign::Left,
            true,
        );
        let hdr_stats = format!(
            "{:.0} FPS  {:.1}ms (Pk {:.1})",
            cur.fps, cur.frame_ms_avg, cur.frame_ms_peak
        );
        r.draw_mono_text(
            &hdr_stats,
            RectF::new(card.x + HUD_PAD + 68.0, cy, chart_w - 68.0, 15.0),
            9.6,
            600,
            frame_col,
            TextAlign::Right,
            true,
        );
        cy += 17.0;

        let f_plot = RectF::new(card.x + HUD_PAD, cy, chart_w, CHART_H_FRAME);
        let f_max = (snap.peak_frame_ms * 1.15).max(budget * 1.4).max(16.7);
        draw_plot_box(r, f_plot, bg_plot, grid_col);
        // Budget reference line
        let by = (f_plot.bottom() - (budget / f_max).clamp(0.0, 1.0) * f_plot.h)
            .clamp(f_plot.y + 1.0, f_plot.bottom() - 1.0);
        draw_dashed_hline(r, f_plot.x + 2.0, f_plot.right() - 2.0, by, Color::rgba(255, 255, 255, 0.24));
        draw_trace(r, f_plot, &snap, f_max, frame_col, 1.35, |s| s.frame_ms_peak);
        let f_scale_lbl = format!("{f_max:.0}ms");
        r.draw_mono_text(
            &f_scale_lbl,
            RectF::new(f_plot.right() - 48.0, f_plot.y + 1.5, 45.0, 11.0),
            8.2,
            500,
            Color::rgba(220, 226, 236, 0.56),
            TextAlign::Right,
            true,
        );
        cy += CHART_H_FRAME + 7.0;

        // 2. CPU / GPU / RAM / VRAM + Dual Trace
        r.draw_mono_text(
            &format!("CPU {:4.1}%", cur.cpu_pct),
            RectF::new(card.x + HUD_PAD, cy, 86.0, 13.0),
            9.6,
            600,
            col_cpu,
            TextAlign::Left,
            true,
        );
        r.draw_mono_text(
            &format!(
                "GPU {:4.1}%{}",
                cur.gpu_pct,
                if cur.gpu_from_pdh { "" } else { "~" }
            ),
            RectF::new(card.x + HUD_PAD + 78.0, cy, 92.0, 13.0),
            9.6,
            600,
            col_gpu,
            TextAlign::Left,
            true,
        );
        r.draw_mono_text(
            &format!("RAM {}", format_mem_mb(cur.ram_mb)),
            RectF::new(card.x + HUD_PAD + 152.0, cy, chart_w - 152.0, 13.0),
            9.0,
            500,
            txt_mid,
            TextAlign::Right,
            true,
        );
        cy += 13.0;
        let vram_text = if snap.vram_budget_mb > 1.0 {
            format!(
                "VRAM {} / {}",
                format_mem_mb(cur.vram_mb),
                format_mem_mb(snap.vram_budget_mb)
            )
        } else {
            format!("VRAM {}", format_mem_mb(cur.vram_mb))
        };
        r.draw_mono_text(
            &format!("Priv {}", format_mem_mb(cur.ram_private_mb)),
            RectF::new(card.x + HUD_PAD, cy, 108.0, 12.0),
            8.6,
            400,
            txt_mid,
            TextAlign::Left,
            true,
        );
        r.draw_mono_text(
            &vram_text,
            RectF::new(card.x + HUD_PAD + 100.0, cy, chart_w - 100.0, 12.0),
            8.6,
            400,
            txt_mid,
            TextAlign::Right,
            true,
        );
        cy += 14.0;

        let cg_plot = RectF::new(card.x + HUD_PAD, cy, chart_w, CHART_H_DUAL);
        let cg_max = (snap.peak_cpu_gpu_pct * 1.25).clamp(25.0, 100.0);
        draw_plot_box(r, cg_plot, bg_plot, grid_col);
        draw_trace(r, cg_plot, &snap, cg_max, col_gpu, 1.25, |s| s.gpu_pct);
        draw_trace(r, cg_plot, &snap, cg_max, col_cpu, 1.35, |s| s.cpu_pct);
        r.draw_mono_text(
            &format!("{cg_max:.0}%"),
            RectF::new(cg_plot.right() - 40.0, cg_plot.y + 1.5, 37.0, 11.0),
            8.2,
            500,
            Color::rgba(220, 226, 236, 0.56),
            TextAlign::Right,
            true,
        );
        cy += CHART_H_DUAL + 7.0;

        // 3. Disk & Network (AM-Light Only) + Dual Trace
        let disk_lbl = format!(
            "{} R {}  W {}",
            i18n::translate_ui_text("磁盘"),
            format_rate_bps(cur.disk_read_bps),
            format_rate_bps(cur.disk_write_bps)
        );
        r.draw_mono_text(
            &disk_lbl,
            RectF::new(card.x + HUD_PAD, cy, chart_w, 13.0),
            9.0,
            600,
            col_disk,
            TextAlign::Left,
            true,
        );
        cy += 13.5;
        let net_lbl = format!(
            "{} ↓ {}  ↑ {}",
            i18n::translate_ui_text("网络"),
            format_rate_bps(cur.net_rx_bps),
            format_rate_bps(cur.net_tx_bps)
        );
        r.draw_mono_text(
            &net_lbl,
            RectF::new(card.x + HUD_PAD, cy, chart_w, 13.0),
            9.0,
            600,
            col_net,
            TextAlign::Left,
            true,
        );
        cy += 15.0;

        let io_plot = RectF::new(card.x + HUD_PAD, cy, chart_w, CHART_H_DUAL);
        let io_max = (snap.peak_io_bps * 1.15).max(64.0 * 1024.0);
        draw_plot_box(r, io_plot, bg_plot, grid_col);
        draw_trace(r, io_plot, &snap, io_max, col_disk, 1.25, |s| {
            s.disk_read_bps + s.disk_write_bps
        });
        draw_trace(r, io_plot, &snap, io_max, col_net, 1.35, |s| {
            s.net_rx_bps + s.net_tx_bps
        });
        r.draw_mono_text(
            &format_rate_bps(io_max),
            RectF::new(io_plot.right() - 72.0, io_plot.y + 1.5, 69.0, 11.0),
            8.2,
            500,
            Color::rgba(220, 226, 236, 0.56),
            TextAlign::Right,
            true,
        );
    }
}

#[inline]
fn draw_plot_box(r: &mut D2DRenderer, rect: RectF, bg: Color, grid: Color) {
    r.fill_rounded_rect(rect, 5.0, bg);
    r.stroke_rounded_rect(rect.inset(0.5, 0.5), 4.5, grid, 1.0);
    let mid_y = rect.center_y();
    r.draw_line(rect.x + 1.0, mid_y, rect.right() - 1.0, mid_y, grid, 1.0);
}

#[inline]
fn draw_dashed_hline(r: &mut D2DRenderer, x0: f32, x1: f32, y: f32, col: Color) {
    let mut x = x0;
    while x < x1 {
        let xe = (x + 5.0).min(x1);
        r.draw_line(x, y, xe, y, col, 1.0);
        x += 9.0;
    }
}

fn draw_trace<F>(
    r: &mut D2DRenderer,
    plot: RectF,
    snap: &perf_monitor::PerfMonitorSnapshot,
    y_max: f32,
    color: Color,
    stroke: f32,
    value_of: F,
) where
    F: Fn(&perf_monitor::PerfSample) -> f32,
{
    let n = snap.len;
    if n < 2 || y_max <= 0.0 {
        return;
    }
    let step_x = (plot.w - 2.0) / (HISTORY_LEN.saturating_sub(1) as f32);
    let start_offset = (HISTORY_LEN - n) as f32;
    let inv_max = 1.0 / y_max;
    let y_bot = plot.bottom() - 1.5;
    let usable_h = (plot.h - 3.0).max(1.0);

    let mut prev_x = 0.0f32;
    let mut prev_y = 0.0f32;
    for i in 0..n {
        let s = &snap.samples[(snap.head + i) % HISTORY_LEN];
        let v = value_of(s);
        let t = if v.is_finite() {
            (v * inv_max).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let px = plot.x + 1.0 + (start_offset + i as f32) * step_x;
        let py = y_bot - t * usable_h;
        if i > 0 {
            r.draw_line(prev_x, prev_y, px, py, color, stroke);
        }
        prev_x = px;
        prev_y = py;
    }
}
