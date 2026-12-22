<?php
// Обязательный плагин (wp-content/mu-plugins) для режима worker: сменились
// настройки, плагины, тема или стили сайта — потоки worker загружаются заново.
// Номер лежит в базе, поэтому его видят все экземпляры.
(static function (): void {
    if (defined('WSOS_WORKER')) {
        return;
    }
    $changed = false;
    $bump = static function () use (&$changed): void {
        if ($changed || wp_installing() && !function_exists('add_action')) {
            return;
        }
        $changed = true;
        add_action('shutdown', static fn() => update_option('wsos_generation', bin2hex(random_bytes(8)), true), PHP_INT_MAX);
    };
    // Меняет настройку посетитель (счётчик плагина) — не повод: иначе потоки
    // перезапускались бы на каждый запрос.
    $option = static function ($name) use ($bump): void {
        if ($name === 'wsos_generation' || $name === 'cron' || str_starts_with($name, '_transient_') || str_starts_with($name, '_site_transient_')) {
            return;
        }
        if (wp_installing() || wp_doing_cron() || (did_action('init') && current_user_can('edit_theme_options')) || $name === 'active_plugins') {
            $bump();
        }
    };
    foreach (['updated_option', 'added_option', 'deleted_option'] as $hook) {
        add_action($hook, $option, 10, 1);
    }
    foreach (['wp_global_styles', 'wp_template', 'wp_template_part', 'wp_navigation', 'wp_block', 'wp_font_face', 'wp_font_family'] as $type) {
        add_action("save_post_$type", $bump, 10, 0);
    }
    foreach (['wp_update_nav_menu', 'switch_theme', 'customize_save_after', 'delete_post_wp_global_styles'] as $hook) {
        add_action($hook, $bump, 10, 0);
    }
})();
