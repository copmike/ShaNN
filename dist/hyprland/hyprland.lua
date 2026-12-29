-- Optional Hyprland (Lua) window rules for ShaNN.
-- Load this file from your ~/.config/hypr/hyprland.lua with:
--   dofile("/usr/share/doc/shann/hyprland.lua")
-- ShaNN never modifies ~/.config/hypr/ automatically.

-- Quick Switcher popup opened from the tray
hl.window_rule({
    name = "shann-quick-switcher",
    match = {
        class = "^(shann)$",
        title = "^(ShaNN Quick Switcher)$",
    },
    float = true,
    center = true,
    stay_focused = true,
})

-- Optional: float modal dialogs while keeping the main ShaNN window tiled
-- hl.window_rule({
--     name = "shann-modals",
--     match = {
--         class = "^(shann)$",
--         modal = true,
--     },
--     float = true,
--     center = true,
-- })

-- Optional keybinding example for Hyprland Lua config:
-- hl.bind("CTRL + ALT + S", hl.dsp.exec_cmd("shann"))
