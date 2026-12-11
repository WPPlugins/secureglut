<?php
defined( 'ABSPATH' ) || exit;

/**
 * Markup helpers for the admin screens (all output is escaped here).
 */
class SecureGlut_UI {

	/** @var string[] Setting keys rendered inside the open form. */
	private static $keys = array();

	/**
	 * Inline SVG icon (24x24 stroke set).
	 *
	 * @param string $name Icon name.
	 * @param int    $size Pixels.
	 * @return string
	 */
	public static function icon( $name, $size = 18 ) {
		$paths = array(
			'shield'  => 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
			'grid'    => 'M3 3h7v7H3z M14 3h7v7h-7z M14 14h7v7h-7z M3 14h7v7H3z',
			'lock'    => 'M5 11h14v10H5z M8 11V7a4 4 0 0 1 8 0v4',
			'flame'   => 'M12 2c1 4 6 6 6 12a6 6 0 0 1-12 0c0-3 2-4 3-7 1 2 2 2 3 0z',
			'file'    => 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M8 13h8 M8 17h8',
			'list'    => 'M8 6h13 M8 12h13 M8 18h13 M3 6h.01 M3 12h.01 M3 18h.01',
			'search'  => 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z M21 21l-4.3-4.3',
			'sliders' => 'M4 21v-7 M4 10V3 M12 21v-9 M12 8V3 M20 21v-5 M20 12V3 M1 14h6 M9 8h6 M17 16h6',
			'key'     => 'M15.5 7.5a4.5 4.5 0 1 1-9 0 4.5 4.5 0 0 1 9 0z M12 11l9 9 M17 16l3-3 M14.5 18.5l2-2',
			'star'    => 'M12 2l3.1 6.3 6.9 1-5 4.9 1.2 6.8-6.2-3.3-6.2 3.3L7 14.2 2 9.3l6.9-1z',
			'check'   => 'M20 6L9 17l-5-5',
			'alert'   => 'M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z M12 9v4 M12 17h.01',
			'x'       => 'M18 6L6 18 M6 6l12 12',
			'user'    => 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2 M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z',
			'home'    => 'M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z M9 22V12h6v10',
			'back'    => 'M15 18l-6-6 6-6',
			'bug'     => 'M8 2l1.9 1.9 M14.1 3.9L16 2 M9 7.1V6a3 3 0 0 1 6 0v1.1 M12 20a6 6 0 0 1-6-6v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3a6 6 0 0 1-6 6z M12 20v-9 M6.5 13H2 M17.5 13H22',
			'clock'   => 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z M12 6v6l4 2',
			'globe'   => 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z M2 12h20 M12 2a15 15 0 0 1 4 10 15 15 0 0 1-4 10 15 15 0 0 1-4-10 15 15 0 0 1 4-10z',
			'phone'   => 'M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z M12 18h.01',
			'download' => 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4 M7 10l5 5 5-5 M12 15V3',
		);
		$d = isset( $paths[ $name ] ) ? $paths[ $name ] : $paths['shield'];
		return '<svg class="sg-icon" width="' . (int) $size . '" height="' . (int) $size . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' . esc_attr( $d ) . '"/></svg>';
	}

	/**
	 * Tags and attributes that the admin screens may output.
	 *
	 * @return array
	 */
	public static function allowed_html() {
		$g = array( 'class' => true, 'id' => true, 'title' => true, 'aria-hidden' => true, 'aria-label' => true, 'data-sg-drawer' => true, 'data-confirm' => true );
		$tags = array();
		foreach ( array( 'div', 'span', 'p', 'section', 'ul', 'li', 'b', 'strong', 'em', 'code', 'small', 'h2', 'h3', 'br', 'nav', 'aside' ) as $t ) {
			$tags[ $t ] = $g;
		}
		$tags['a']        = $g + array( 'href' => true, 'target' => true, 'rel' => true );
		$tags['label']    = $g + array( 'for' => true );
		$tags['button']   = $g + array( 'type' => true, 'name' => true, 'value' => true, 'disabled' => true );
		$tags['form']     = $g + array( 'action' => true, 'method' => true, 'data-confirm' => true );
		$tags['input']    = $g + array( 'type' => true, 'name' => true, 'value' => true, 'checked' => true, 'min' => true, 'max' => true, 'step' => true, 'placeholder' => true, 'disabled' => true, 'readonly' => true, 'maxlength' => true, 'autocomplete' => true, 'spellcheck' => true, 'tabindex' => true );
		$tags['select']   = $g + array( 'name' => true, 'disabled' => true );
		$tags['option']   = array( 'value' => true, 'selected' => true );
		$tags['textarea'] = $g + array( 'name' => true, 'rows' => true, 'cols' => true, 'placeholder' => true, 'disabled' => true, 'spellcheck' => true );
		$tags['svg']      = $g + array( 'width' => true, 'height' => true, 'viewbox' => true, 'fill' => true, 'stroke' => true, 'stroke-width' => true, 'stroke-linecap' => true, 'stroke-linejoin' => true, 'xmlns' => true );
		$tags['path']     = array( 'd' => true, 'fill' => true, 'stroke' => true, 'stroke-width' => true, 'stroke-linecap' => true, 'stroke-dasharray' => true, 'transform' => true );
		$tags['circle']   = array( 'cx' => true, 'cy' => true, 'r' => true, 'fill' => true, 'stroke' => true, 'stroke-width' => true, 'stroke-linecap' => true, 'stroke-dasharray' => true, 'transform' => true );
		return $tags;
	}

	/**
	 * Filter markup that was built from escaped parts down to the allowed tags.
	 *
	 * @param string $html HTML.
	 * @return string
	 */
	public static function kses( $html ) {
		return wp_kses( (string) $html, self::allowed_html() );
	}

	/**
	 * Coloured label.
	 *
	 * @param string $text Text.
	 * @param string $type ok | warn | bad | info | muted.
	 * @return string
	 */
	public static function badge( $text, $type = 'muted' ) {
		return '<span class="sg-badge sg-badge-' . esc_attr( $type ) . '">' . esc_html( $text ) . '</span>';
	}

	/* ── Cards ────────────────────────────────────────────────────────────── */

	/**
	 * Open a card.
	 *
	 * @param string $title Title.
	 * @param string $desc  Description.
	 * @param string $extra Extra header HTML (already escaped).
	 * @return void
	 */
	public static function card_start( $title = '', $desc = '', $extra = '' ) {
		echo '<section class="sg-card">';
		if ( $title ) {
			echo '<div class="sg-card-head"><div><h2 class="sg-card-title">' . esc_html( $title ) . '</h2>';
			if ( $desc ) {
				echo '<p class="sg-card-desc">' . esc_html( $desc ) . '</p>';
			}
			echo '</div>';
			echo wp_kses( $extra, SecureGlut_UI::allowed_html() );
			echo '</div>';
		}
	}

	/** Close a card. */
	public static function card_end() {
		echo '</section>';
	}

	/**
	 * Stat tile.
	 *
	 * @param string $label Label.
	 * @param mixed  $value Value.
	 * @param string $icon  Icon name.
	 * @param string $tone  default | warn | bad | ok.
	 * @return void
	 */
	public static function stat( $label, $value, $icon = 'shield', $tone = 'default' ) {
		echo wp_kses( '<div class="sg-stat sg-stat-' . esc_attr( $tone ) . '"><div class="sg-stat-icon">' . self::icon( $icon, 20 ) . '</div><div><div class="sg-stat-label">' . esc_html( $label ) . '</div><div class="sg-stat-value">' . esc_html( (string) $value ) . '</div></div></div>', SecureGlut_UI::allowed_html() );
	}

	/**
	 * Notice box inside a page.
	 *
	 * @param string $html Message (allowed HTML only).
	 * @param string $type info | warn | bad | ok.
	 * @return void
	 */
	public static function notice( $html, $type = 'info' ) {
		echo '<div class="sg-notice sg-notice-' . esc_attr( $type ) . '">' . wp_kses( $html, array( 'strong' => array(), 'code' => array(), 'a' => array( 'href' => array(), 'target' => array(), 'rel' => array() ), 'br' => array(), 'em' => array() ) ) . '</div>';
	}

	/* ── Forms ────────────────────────────────────────────────────────────── */

	/**
	 * Open a settings form for a page.
	 *
	 * @param string $page_key Page key (for the redirect back).
	 * @return void
	 */
	public static function form_start( $page_key ) {
		self::$keys = array();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="sg-form">';
		echo '<input type="hidden" name="action" value="secureglut_save">';
		echo '<input type="hidden" name="secureglut_page" value="' . esc_attr( $page_key ) . '">';
		wp_nonce_field( 'secureglut_save' );
	}

	/**
	 * Close the form with the save button.
	 *
	 * @return void
	 */
	public static function form_end() {
		foreach ( array_unique( self::$keys ) as $key ) {
			echo '<input type="hidden" name="secureglut_keys[]" value="' . esc_attr( $key ) . '">';
		}
		echo '<div class="sg-form-actions"><button type="submit" class="sg-btn sg-btn-primary">' . esc_html__( 'Save changes', 'secureglut' ) . '</button></div></form>';
		self::$keys = array();
	}

	/**
	 * Row frame: label + description left, control right.
	 *
	 * @param string $label   Label.
	 * @param string $desc    Description.
	 * @param string $control Control HTML (escaped by caller).
	 * @param string $for     Input id.
	 * @param string $class   Extra classes.
	 * @return void
	 */
	private static function row( $label, $desc, $control, $for = '', $class = '' ) {
		echo '<div class="sg-row ' . esc_attr( $class ) . '"><div class="sg-row-text"><label class="sg-row-label"' . ( $for ? ' for="' . esc_attr( $for ) . '"' : '' ) . '>' . wp_kses_post( $label ) . '</label>';
		if ( $desc ) {
			echo '<p class="sg-row-desc">' . wp_kses_post( $desc ) . '</p>';
		}
		echo wp_kses( '</div><div class="sg-row-control">' . $control . '</div></div>', SecureGlut_UI::allowed_html() );
	}

	/**
	 * On/off switch bound to a bool setting.
	 *
	 * @param string $key   Setting key.
	 * @param string $label Label.
	 * @param string $desc  Description.
	 * @return void
	 */
	public static function switch_row( $key, $label, $desc = '' ) {
		self::$keys[] = $key;
		$id           = 'sg_' . $key;
		$control      = '<label class="sg-switch"><input type="checkbox" id="' . esc_attr( $id ) . '" name="secureglut_opt[' . esc_attr( $key ) . ']" value="1"' . checked( (bool) SecureGlut_Settings::get( $key ), true, false ) . '><span class="sg-slider"></span></label>';
		self::row( $label, $desc, $control, $id );
	}

	/**
	 * Number input.
	 *
	 * @param string $key   Setting key.
	 * @param string $label Label.
	 * @param string $desc  Description.
	 * @param string $unit  Unit text after the field.
	 * @return void
	 */
	public static function number_row( $key, $label, $desc = '', $unit = '' ) {
		self::$keys[] = $key;
		$def          = SecureGlut_Settings::schema()[ $key ];
		$id           = 'sg_' . $key;
		$control      = '<input type="number" class="sg-input sg-input-sm" id="' . esc_attr( $id ) . '" name="secureglut_opt[' . esc_attr( $key ) . ']" value="' . esc_attr( (string) SecureGlut_Settings::get( $key ) ) . '"'
			. ( isset( $def['min'] ) ? ' min="' . (int) $def['min'] . '"' : '' ) . ( isset( $def['max'] ) ? ' max="' . (int) $def['max'] . '"' : '' ) . '>'
			. ( $unit ? '<span class="sg-unit">' . esc_html( $unit ) . '</span>' : '' );
		self::row( $label, $desc, $control, $id );
	}

	/**
	 * Text / email input.
	 *
	 * @param string $key         Setting key.
	 * @param string $label       Label.
	 * @param string $desc        Description.
	 * @param string $placeholder Placeholder.
	 * @param string $type        Input type.
	 * @return void
	 */
	public static function text_row( $key, $label, $desc = '', $placeholder = '', $type = 'text' ) {
		self::$keys[] = $key;
		$id           = 'sg_' . $key;
		$control      = '<input type="' . esc_attr( $type ) . '" class="sg-input" id="' . esc_attr( $id ) . '" name="secureglut_opt[' . esc_attr( $key ) . ']" value="' . esc_attr( (string) SecureGlut_Settings::get( $key ) ) . '" placeholder="' . esc_attr( $placeholder ) . '">';
		self::row( $label, $desc, $control, $id );
	}

	/**
	 * Select.
	 *
	 * @param string $key     Setting key.
	 * @param string $label   Label.
	 * @param string $desc    Description.
	 * @param array  $choices Value => label.
	 * @return void
	 */
	public static function select_row( $key, $label, $desc, array $choices ) {
		self::$keys[] = $key;
		$id           = 'sg_' . $key;
		$current      = (string) SecureGlut_Settings::get( $key );
		$control      = '<select class="sg-input" id="' . esc_attr( $id ) . '" name="secureglut_opt[' . esc_attr( $key ) . ']">';
		foreach ( $choices as $value => $text ) {
			$control .= '<option value="' . esc_attr( (string) $value ) . '"' . selected( $current, (string) $value, false ) . '>' . esc_html( $text ) . '</option>';
		}
		$control .= '</select>';
		self::row( $label, $desc, $control, $id );
	}

	/**
	 * Textarea (one entry per line).
	 *
	 * @param string $key         Setting key.
	 * @param string $label       Label.
	 * @param string $desc        Description.
	 * @param string $placeholder Placeholder.
	 * @param int    $rows        Rows.
	 * @return void
	 */
	public static function textarea_row( $key, $label, $desc = '', $placeholder = '', $rows = 5 ) {
		self::$keys[] = $key;
		$id           = 'sg_' . $key;
		$control      = '<textarea class="sg-input sg-textarea" rows="' . (int) $rows . '" id="' . esc_attr( $id ) . '" name="secureglut_opt[' . esc_attr( $key ) . ']" placeholder="' . esc_attr( $placeholder ) . '" spellcheck="false">' . esc_textarea( (string) SecureGlut_Settings::get( $key ) ) . '</textarea>';
		self::row( $label, $desc, $control, $id, 'sg-row-stack' );
	}

	/**
	 * A group of checkboxes stored in a "list" setting (one value per line).
	 *
	 * @param string $key     Setting key.
	 * @param string $label   Label.
	 * @param string $desc    Description.
	 * @param array  $choices Value => label.
	 * @return void
	 */
	public static function checkbox_group_row( $key, $label, $desc, array $choices ) {
		self::$keys[] = $key;
		$current      = SecureGlut_Settings::get_list( $key );
		$control      = '<input type="hidden" name="secureglut_opt[' . esc_attr( $key ) . '][]" value=""><div class="sg-checkgroup">';
		foreach ( $choices as $value => $text ) {
			$control .= '<label class="sg-check"><input type="checkbox" name="secureglut_opt[' . esc_attr( $key ) . '][]" value="' . esc_attr( (string) $value ) . '"' . checked( in_array( (string) $value, $current, true ), true, false ) . '> ' . esc_html( $text ) . '</label>';
		}
		$control .= '</div>';
		self::row( $label, $desc, $control, '', 'sg-row-stack' );
	}

	/**
	 * Colour picker (native).
	 *
	 * @param string $key   Setting key.
	 * @param string $label Label.
	 * @param string $desc  Description.
	 * @param string $fallback Colour shown when empty.
	 * @return void
	 */
	public static function color_row( $key, $label, $desc = '', $fallback = '#059669' ) {
		self::$keys[] = $key;
		$id           = 'sg_' . $key;
		$value        = (string) SecureGlut_Settings::get( $key );
		$control      = '<input type="color" class="sg-color" id="' . esc_attr( $id ) . '" name="secureglut_opt[' . esc_attr( $key ) . ']" value="' . esc_attr( $value ? $value : $fallback ) . '">';
		self::row( $label, $desc, $control, $id );
	}

	/**
	 * A one-button POST form for an admin-post action.
	 *
	 * @param string $action  Action name (also the nonce action).
	 * @param string $label   Button text.
	 * @param array  $fields  Hidden fields.
	 * @param string $class   Button classes.
	 * @param string $confirm Confirm message.
	 * @return void
	 */
	public static function action_button( $action, $label, array $fields = array(), $class = 'sg-btn', $confirm = '' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="sg-inline-form"' . ( $confirm ? ' data-confirm="' . esc_attr( $confirm ) . '"' : '' ) . '>';
		echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '">';
		wp_nonce_field( $action );
		foreach ( $fields as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $value ) . '">';
		}
		echo '<button type="submit" class="' . esc_attr( $class ) . '">' . esc_html( $label ) . '</button></form>';
	}
}
