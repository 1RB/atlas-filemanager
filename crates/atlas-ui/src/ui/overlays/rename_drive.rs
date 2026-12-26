//! Rename-drive modal (stores a custom Atlas-only display name per mount point, #131).

use crate::app::App;
use gpui::prelude::*;
use gpui::{
    div, px, AnyElement, Context, Entity, FocusHandle, Focusable, KeyDownEvent, MouseButton, Window,
};
use gpui_component::input::InputState;
use gpui_component::{h_flex, v_flex, ActiveTheme};
use std::path::PathBuf;

impl App {
    pub(crate) fn open_rename_drive(&mut self, mount_point: PathBuf, default_label: String) {
        self.renaming_drive = Some((mount_point, default_label));
        self.rename_drive_input = None;
    }

    pub(crate) fn rename_drive_input(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<InputState> {
        let seed = self
            .renaming_drive
            .as_ref()
            .map(|(mp, default_label)| {
                self.state
                    .settings
                    .custom_drive_name(mp)
                    .map(str::to_string)
                    .unwrap_or_else(|| default_label.clone())
            })
            .unwrap_or_default();
        self.rename_drive_input
            .get_or_insert_with(|| crate::ui::text_input::single_line(window, cx, "", seed))
            .clone()
    }

    pub(crate) fn rename_drive_focus(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> FocusHandle {
        self.rename_drive_input(window, cx)
            .read(cx)
            .focus_handle(cx)
    }

    fn close_rename_drive(&mut self) {
        self.renaming_drive = None;
        self.rename_drive_input = None;
    }

    fn submit_rename_drive(&mut self, cx: &mut Context<Self>) {
        let value = self
            .rename_drive_input
            .clone()
            .map(|e| e.read(cx).value().to_string())
            .unwrap_or_default();
        if let Some((mount_point, _)) = self.renaming_drive.take() {
            self.state
                .settings
                .set_custom_drive_name(&mount_point, Some(value));
            atlas_core::util::config::save_settings(&self.state.settings);
        }
        self.rename_drive_input = None;
    }

    fn reset_rename_drive(&mut self) {
        if let Some((mount_point, _)) = self.renaming_drive.take() {
            self.state
                .settings
                .set_custom_drive_name(&mount_point, None);
            atlas_core::util::config::save_settings(&self.state.settings);
        }
        self.rename_drive_input = None;
    }

    pub(crate) fn render_rename_drive(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (popover, fg, muted, border, accent, accent_fg) = {
            let t = cx.theme();
            (
                t.popover,
                t.popover_foreground,
                t.muted_foreground,
                t.border,
                t.accent,
                t.accent_foreground,
            )
        };
        let has_custom = self
            .renaming_drive
            .as_ref()
            .is_some_and(|(mp, _)| self.state.settings.custom_drive_name(mp).is_some());
        let mount_hint = self
            .renaming_drive
            .as_ref()
            .map(|(mp, _)| mp.display().to_string())
            .unwrap_or_default();
        let view = cx.entity();
        let focus = self.overlay_focus(cx);
        let input = self.rename_drive_input(window, cx);

        let cancel_view = view.clone();
        let reset_view = view.clone();
        let save_view = view.clone();
        let panel = v_flex()
            .w(px(360.))
            .bg(popover)
            .text_color(fg)
            .border_1()
            .border_color(border)
            .rounded_lg()
            .shadow_lg()
            .occlude()
            .p_4()
            .gap_3()
            .track_focus(&focus)
            .capture_key_down(cx.listener(|this, ev: &KeyDownEvent, _w, cx| {
                match ev.keystroke.key.as_str() {
                    "escape" => {
                        this.close_rename_drive();
                        cx.stop_propagation();
                        cx.notify();
                    }
                    "enter" => {
                        this.submit_rename_drive(cx);
                        cx.stop_propagation();
                        cx.notify();
                    }
                    _ => {}
                }
            }))
            .child(
                div()
                    .text_lg()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .child("Rename drive"),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_xs().text_color(muted).child(mount_hint))
                    .child(crate::ui::text_input::bordered(&input)),
            )
            .child(
                h_flex()
                    .justify_between()
                    .items_center()
                    .child(if has_custom {
                        div()
                            .id("rename-drive-reset")
                            .px_2()
                            .py_1()
                            .rounded_md()
                            .text_xs()
                            .text_color(muted)
                            .cursor_pointer()
                            .hover(|h| h.bg(border))
                            .child("Reset")
                            .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                reset_view.update(cx, |this, cx| {
                                    this.reset_rename_drive();
                                    cx.notify();
                                });
                            })
                            .into_any_element()
                    } else {
                        div().into_any_element()
                    })
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                div()
                                    .id("rename-drive-cancel")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .border_1()
                                    .border_color(border)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(border))
                                    .child(rust_i18n::t!("cloud_rename_cancel").to_string())
                                    .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                        cancel_view.update(cx, |this, cx| {
                                            this.close_rename_drive();
                                            cx.notify();
                                        });
                                    }),
                            )
                            .child(
                                div()
                                    .id("rename-drive-save")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .border_1()
                                    .border_color(accent)
                                    .bg(accent)
                                    .text_color(accent_fg)
                                    .cursor_pointer()
                                    .child(rust_i18n::t!("cloud_rename_save").to_string())
                                    .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                        save_view.update(cx, |this, cx| {
                                            this.submit_rename_drive(cx);
                                            cx.notify();
                                        });
                                    }),
                            ),
                    ),
            );

        self.overlay_scrim_custom(
            "scrim-rename-drive",
            view,
            |this| this.close_rename_drive(),
            focus,
            panel.into_any_element(),
            cx,
        )
    }
}
