<?php

/*
 * FusionPBX
 * Version: MPL 1.1
 *
 * The contents of this file are subject to the Mozilla Public License Version
 * 1.1 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 * http://www.mozilla.org/MPL/
 *
 * The contents of this file are distributed in the hope that it will be
 * useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 *
 * Copyright (C) 2008-2026 Teluu Inc.
 */

/**
 * Authenticate FusionPBX users against an Azure AD B2C user flow or policy.
 */
class open_id_azure_b2c extends open_id_microsoft {

	private $issuer;

	public function __construct(string $scope = "openid email profile") {
		global $settings;

		if (!($settings instanceof settings)) {
			$settings = new settings([
				'database' => database::new(),
				'domain_uuid' => $_SESSION['domain_uuid'] ?? '',
				'user_uuid' => $_SESSION['user_uuid'] ?? '',
			]);
		}

		$this->suppress_errors = $settings->get('open_id', 'suppress_errors', true);
		$this->client_id = $this->get_setting($settings, 'azure_b2c_client_id');
		$this->client_secret = $this->get_setting($settings, 'azure_b2c_client_secret');
		$this->redirect_uri = $this->get_setting($settings, 'azure_b2c_redirect_uri');

		if ($this->client_id === '' || $this->client_secret === '') {
			throw new \InvalidArgumentException(
				'Azure B2C client ID and client secret must be configured.'
			);
		}

		if (str_contains($this->redirect_uri, '{$domain_name}')) {
			$host = $_SERVER['HTTP_HOST'] ?? '';
			if ($host === '') {
				throw new \InvalidArgumentException(
					'The Azure B2C redirect URI requires a domain name.'
				);
			}
			$this->redirect_uri = str_replace('{$domain_name}', $host, $this->redirect_uri);
		}
		$this->redirect_uri = str_replace('{$plugin}', self::class, $this->redirect_uri);
		if (!$this->is_https_url($this->redirect_uri)) {
			throw new \InvalidArgumentException(
				'The Azure B2C redirect URI must be an HTTPS URL.'
			);
		}

		$mapping = $this->get_setting($settings, 'azure_b2c_username_mapping');
		if (!str_contains($mapping, '=')) {
			throw new \InvalidArgumentException(
				'azure_b2c_username_mapping must map an OIDC claim to a users table column.'
			);
		}
		[$claim_name, $table_field] = explode('=', $mapping, 2);
		$this->microsoft_field = trim($claim_name);
		$this->table_field = trim($table_field);
		if ($this->microsoft_field === '' || $this->table_field === ''
				|| !database::is_valid_identifier($this->table_field)) {
			throw new \InvalidArgumentException(
				'azure_b2c_username_mapping contains an invalid claim or users table column.'
			);
		}
		if (!$this->suppress_errors && !$settings->database()->column_exists(
				database::TABLE_PREFIX . 'users',
				$this->table_field
		)) {
			throw new \InvalidArgumentException(
				'The Azure B2C username mapping column does not exist in the users table.'
			);
		}

		$tenant = $this->get_setting($settings, 'azure_b2c_tenant');
		$policy = $this->get_setting($settings, 'azure_b2c_policy');
		if (!preg_match('/^[A-Za-z0-9-]+$/', $tenant)
				|| !preg_match('/^[A-Za-z0-9._-]+$/', $policy)) {
			throw new \InvalidArgumentException(
				'Azure B2C tenant and policy must be configured with valid names.'
			);
		}

		$this->discovery_url = 'https://' . $tenant . '.b2clogin.com/'
			. $tenant . '.onmicrosoft.com/' . rawurlencode($policy)
			. '/v2.0/.well-known/openid-configuration';
		$this->scope = $scope;
	}

	public function authenticate(): array {
		if (isset($_SESSION['azure_b2c_account_selection'])) {
			return $this->complete_account_selection();
		}

		$is_callback = isset($_GET['code']) || isset($_GET['error']);

		if ($is_callback) {
			$state = $_GET['state'] ?? null;
			$expected_state = $_SESSION['open_id_state'] ?? null;
			if (!is_string($state) || !is_string($expected_state)
					|| $expected_state === '' || !hash_equals($expected_state, $state)) {
				$this->clear_auth_state();
				error_log('Azure B2C login returned an invalid state value.');
				return ['authorized' => false];
			}

			if (isset($_GET['error'])) {
				$this->clear_auth_state();
				return ['authorized' => false];
			}

			if (!is_string($_GET['code']) || $_GET['code'] === '') {
				$this->clear_auth_state();
				error_log('Azure B2C login returned an invalid authorization code.');
				return ['authorized' => false];
			}
		} else {
			$_SESSION['open_id_action'] = self::class;
		}

		try {
			$result = parent::authenticate();
		} catch (\Throwable $e) {
			$this->clear_auth_state();
			error_log('Azure B2C login failed: ' . $e->getMessage());
			if (!$this->suppress_errors) {
				throw $e;
			}
			return ['authorized' => false];
		}

		if ($is_callback) {
			$this->clear_auth_state();
			if (isset($_SESSION['azure_b2c_account_selection'])) {
				$_SESSION['open_id_action'] = self::class;
			}
		}
		if (!empty($result['authorized'])) {
			$result['plugin'] = self::class;
			$this->populate_login_session($result);
		}

		return $result;
	}

	private function populate_login_session(array $result): void {
		$_SESSION['domain_name'] = (string)($result['domain_name'] ?? '');
		$_SESSION['domain_uuid'] = (string)($result['domain_uuid'] ?? '');
		$_SESSION['username'] = (string)($result['username'] ?? '');
		$_SESSION['user_uuid'] = (string)($result['user_uuid'] ?? '');
		$_SESSION['user_email'] = (string)($result['user_email'] ?? '');
		$_SESSION['authorized'] = true;
	}

	protected function handle_user_not_found(array $claims): void {
		$project_path = defined('PROJECT_PATH') ? rtrim(PROJECT_PATH, '/') : '';
		$signoff_url = $project_path . '/signoff.php';

		$this->render_login_page_start(
			'Account not found',
			'No account found'
		);
		echo '<p class="login_text">No enabled account was found for '
			. 'the signed-in identity. To try another SSO account, sign off and '
			. 'return to the login page.</p>';
		echo '<p><a class="btn" href="'
			. htmlspecialchars(
				$signoff_url,
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			) . '">Sign off of SSO and try again</a></p>';
		$this->render_login_page_end();
	}

	protected function select_user(
		array $users,
		array $claims,
		string $access_token,
		string $id_token
	): ?array {
		if (count($users) < 2) {
			return parent::select_user($users, $claims, $access_token, $id_token);
		}

		$state = $_SESSION['open_id_state'] ?? '';
		if (!is_string($state) || $state === '') {
			throw new \RuntimeException('Azure B2C account selection state is unavailable.');
		}

		$selection_token = bin2hex(random_bytes(32));
		$_SESSION['azure_b2c_account_selection'] = [
			'state' => $state,
			'token' => $selection_token,
			'expires_at' => time() + 300,
			'users' => $users,
			'user_email' => $claims['email']
				?? $claims['preferred_username']
				?? $claims[$this->microsoft_field],
			'access_token' => $access_token,
			'id_token' => $id_token,
			'end_session_endpoint' => $this->end_session_endpoint,
		];

		$script_name = $_SERVER['SCRIPT_NAME'] ?? $_SERVER['PHP_SELF'] ?? '';
		if (!is_string($script_name) || $script_name === '') {
			throw new \RuntimeException('Azure B2C account selection URL is unavailable.');
		}
		$form_action = $script_name . '?action=' . rawurlencode(self::class);

		$this->render_login_page_start('Select account', 'Select your account');
		echo '<form method="post" action="'
			. htmlspecialchars($form_action, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
			. '" autocomplete="off">';
		foreach ($users as $user) {
			$user_uuid = htmlspecialchars(
				(string)($user['user_uuid'] ?? ''),
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			);
			$account = htmlspecialchars(
				(string)($user['username'] ?? '') . ' at '
					. (string)($user['domain_name'] ?? ''),
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			);
			echo '<label class="login_text" style="display:block;text-align:left;'
				. 'margin:12px 0;cursor:pointer"><input type="radio" '
				. 'name="selected_user_uuid" value="' . $user_uuid
				. '" required> ' . $account . '</label>';
		}
		echo '<input type="hidden" name="selection_state" value="'
			. htmlspecialchars($state, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '">';
		echo '<input type="hidden" name="selection_token" value="'
			. htmlspecialchars(
				$selection_token,
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			) . '">';
		echo '<button class="btn" type="submit">Continue</button></form>';
		$this->render_login_page_end();

		return null;
	}

	private function render_login_page_start(string $title, string $heading): void {
		global $settings;

		$project_path = defined('PROJECT_PATH') ? rtrim(PROJECT_PATH, '/') : '';
		$template_name = $settings->get('domain', 'template', 'default');
		if (!is_string($template_name)
				|| !preg_match('/^[A-Za-z0-9._-]+$/', $template_name)
				|| !is_file(dirname(__DIR__, 4) . DIRECTORY_SEPARATOR . 'themes'
					. DIRECTORY_SEPARATOR . $template_name
					. DIRECTORY_SEPARATOR . 'css.php')) {
			$template_name = 'default';
		}

		$login_logo = $settings->get('theme', 'logo_login', '');
		if (!is_string($login_logo) || $login_logo === '') {
			$login_logo = $settings->get('theme', 'logo', '');
		}
		if (!is_string($login_logo) || $login_logo === '') {
			$login_logo = $project_path . '/themes/default/images/logo_login.png';
		}
		$login_logo_width = $settings->get(
			'theme',
			'login_logo_width',
			'auto; max-width: 300px'
		);
		$login_logo_height = $settings->get(
			'theme',
			'login_logo_height',
			'auto; max-height: 300px'
		);
		if (!is_string($login_logo_width) || $login_logo_width === '') {
			$login_logo_width = 'auto; max-width: 300px';
		}
		if (!is_string($login_logo_height) || $login_logo_height === '') {
			$login_logo_height = 'auto; max-height: 300px';
		}
		$custom_css = $settings->get('theme', 'custom_css', '');

		header('Content-Type: text/html; charset=utf-8');
		header('Cache-Control: no-store, private');
		echo '<!doctype html><html lang="en"><head><meta charset="utf-8">';
		echo '<meta name="viewport" content="width=device-width, initial-scale=1">';
		echo '<title>' . htmlspecialchars(
			$title,
			ENT_QUOTES | ENT_SUBSTITUTE,
			'UTF-8'
		) . '</title>';
		echo '<link rel="stylesheet" href="'
			. htmlspecialchars(
				$project_path . '/resources/bootstrap/css/bootstrap.min.css.php',
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			) . '">';
		echo '<link rel="stylesheet" href="'
			. htmlspecialchars(
				$project_path . '/themes/' . rawurlencode($template_name) . '/css.php',
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			) . '">';
		if (is_string($custom_css) && $custom_css !== '') {
			echo '<link rel="stylesheet" href="'
				. htmlspecialchars(
					$custom_css,
					ENT_QUOTES | ENT_SUBSTITUTE,
					'UTF-8'
				) . '">';
		}
		echo '</head><body class="login_text"><div id="default_login">';
		echo '<a href="' . htmlspecialchars(
			$project_path . '/',
			ENT_QUOTES | ENT_SUBSTITUTE,
			'UTF-8'
		) . '"><img id="login_logo" style="width: '
			. htmlspecialchars(
				$login_logo_width,
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			)
			. '; height: '
			. htmlspecialchars(
				$login_logo_height,
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			)
			. ';" src="' . htmlspecialchars(
				$login_logo,
				ENT_QUOTES | ENT_SUBSTITUTE,
				'UTF-8'
			) . '" alt=""></a><br>';
		echo '<div class="login_body_inner"><div id="default_login_card">';
		echo '<h5 class="login_text">' . htmlspecialchars(
			$heading,
			ENT_QUOTES | ENT_SUBSTITUTE,
			'UTF-8'
		) . '</h5>';
	}

	private function render_login_page_end(): void {
		global $settings;

		echo '</div></div></div>';
		$footer = $settings->get('theme', 'footer', '');
		if (is_string($footer) && $footer !== '') {
			echo '<div id="footer_login"><span class="footer">' . $footer
				. '</span></div>';
		}
		echo '</body></html>';
	}

	private function complete_account_selection(): array {
		$selection = $_SESSION['azure_b2c_account_selection'];
		$valid_request = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST'
			&& is_array($selection)
			&& is_string($_POST['selection_state'] ?? null)
			&& is_string($_POST['selection_token'] ?? null)
			&& is_string($_POST['selected_user_uuid'] ?? null)
			&& is_string($selection['state'] ?? null)
			&& is_string($selection['token'] ?? null)
			&& (int)($selection['expires_at'] ?? 0) >= time()
			&& hash_equals($selection['state'], $_POST['selection_state'])
			&& hash_equals($selection['token'], $_POST['selection_token']);
		$user = null;
		if ($valid_request && is_array($selection['users'] ?? null)) {
			foreach ($selection['users'] as $candidate) {
				if (is_array($candidate)
						&& ($candidate['user_uuid'] ?? null)
							=== $_POST['selected_user_uuid']) {
					$user = $candidate;
					break;
				}
			}
		}

		unset($_SESSION['azure_b2c_account_selection']);
		$this->clear_auth_state();
		if ($user === null) {
			error_log('Azure B2C account selection was invalid or expired.');
			return ['authorized' => false];
		}

		$_SESSION['open_id_access_token'] = $selection['access_token'];
		$_SESSION['open_id_session_token'] = $selection['id_token'];
		$_SESSION['open_id_end_session'] = $selection['end_session_endpoint'];
		$_SESSION['authorized'] = true;

		$result = [
			'plugin' => self::class,
			'domain_uuid' => $user['domain_uuid'],
			'domain_name' => $user['domain_name'],
			'username' => $user['username'],
			'user_uuid' => $user['user_uuid'],
			'user_email' => $selection['user_email'],
			'authorized' => true,
		];
		$this->populate_login_session($result);

		return $result;
	}

	protected function load_discovery() {
		$curl = curl_init($this->discovery_url);
		if ($curl === false) {
			throw new \RuntimeException('Unable to initialize Azure B2C discovery.');
		}

		curl_setopt_array($curl, [
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_CONNECTTIMEOUT => 10,
			CURLOPT_TIMEOUT => 20,
			CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2,
		]);
		$response = curl_exec($curl);
		$status = (int)curl_getinfo($curl, CURLINFO_HTTP_CODE);
		$error = curl_error($curl);
		curl_close($curl);

		if ($response === false) {
			throw new \RuntimeException('Azure B2C discovery failed: ' . $error);
		}
		if ($status < 200 || $status >= 300) {
			throw new \RuntimeException(
				'Azure B2C discovery returned HTTP ' . $status . '.'
			);
		}

		$metadata = json_decode($response, true);
		if (!is_array($metadata)) {
			throw new \RuntimeException('Azure B2C discovery returned invalid JSON.');
		}
		foreach (['authorization_endpoint', 'token_endpoint', 'issuer'] as $name) {
			if (!is_string($metadata[$name] ?? null)
					|| !$this->is_https_url($metadata[$name])) {
				throw new \RuntimeException(
					'Azure B2C discovery returned an invalid HTTPS ' . $name . '.'
				);
			}
		}
		if (!empty($metadata['userinfo_endpoint'])
				&& (!$this->is_https_url($metadata['userinfo_endpoint']))) {
			throw new \RuntimeException(
				'Azure B2C discovery returned an invalid HTTPS userinfo_endpoint.'
			);
		}

		$this->auth_endpoint = $metadata['authorization_endpoint'];
		$this->token_endpoint = $metadata['token_endpoint'];
		$this->userinfo_endpoint = $metadata['userinfo_endpoint'] ?? '';
		$this->end_session_endpoint = $metadata['end_session_endpoint'] ?? '';
		$this->issuer = $metadata['issuer'];
	}

	public function get_authorization_url(): string {
		$state = $_SESSION['open_id_state'] ?? '';
		$verifier = $_SESSION['open_id_code_verifier'] ?? '';
		if (!is_string($state) || $state === ''
				|| !is_string($verifier) || $verifier === '') {
			throw new \RuntimeException('Azure B2C login state is unavailable.');
		}

		$nonce = bin2hex(random_bytes(32));
		$_SESSION['open_id_nonce'] = $nonce;
		$this->state = $state;
		$challenge = rtrim(strtr(
			base64_encode(hash('sha256', $verifier, true)),
			'+/',
			'-_'
		), '=');

		$params = [
			'client_id' => $this->client_id,
			'redirect_uri' => $this->redirect_uri,
			'response_type' => 'code',
			'response_mode' => 'query',
			'scope' => $this->scope,
			'state' => $state,
			'nonce' => $nonce,
			'code_challenge' => $challenge,
			'code_challenge_method' => 'S256',
		];

		return $this->auth_endpoint . '?'
			. http_build_query($params, '', '&', PHP_QUERY_RFC3986);
	}

	public function exchange_code_for_token(string $code): ?array {
		$verifier = $_SESSION['open_id_code_verifier'] ?? '';
		if (!is_string($verifier) || $verifier === '') {
			throw new \RuntimeException('Azure B2C code verifier is unavailable.');
		}

		$curl = curl_init($this->token_endpoint);
		if ($curl === false) {
			throw new \RuntimeException('Unable to initialize Azure B2C token exchange.');
		}
		curl_setopt_array($curl, [
			CURLOPT_POST => true,
			CURLOPT_POSTFIELDS => http_build_query([
				'grant_type' => 'authorization_code',
				'client_id' => $this->client_id,
				'client_secret' => $this->client_secret,
				'code' => $code,
				'redirect_uri' => $this->redirect_uri,
				'code_verifier' => $verifier,
				'scope' => $this->scope,
			], '', '&', PHP_QUERY_RFC3986),
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_CONNECTTIMEOUT => 10,
			CURLOPT_TIMEOUT => 20,
			CURLOPT_HTTPHEADER => [
				'Accept: application/json',
				'Content-Type: application/x-www-form-urlencoded',
			],
			CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2,
		]);
		$response = curl_exec($curl);
		$status = (int)curl_getinfo($curl, CURLINFO_HTTP_CODE);
		$error = curl_error($curl);
		curl_close($curl);

		if ($response === false) {
			throw new \RuntimeException('Azure B2C token exchange failed: ' . $error);
		}
		if ($status < 200 || $status >= 300) {
			throw new \RuntimeException(
				'Azure B2C token exchange returned HTTP ' . $status . '.'
			);
		}

		$tokens = json_decode($response, true);
		if (!is_array($tokens) || !is_string($tokens['id_token'] ?? null)) {
			throw new \RuntimeException(
				'Azure B2C token response did not contain an ID token.'
			);
		}

		return $tokens;
	}

	protected function decode_id_token(string $id_token): array {
		$parts = explode('.', $id_token);
		if (count($parts) !== 3) {
			throw new \RuntimeException('Azure B2C returned an invalid ID token.');
		}

		$payload = strtr($parts[1], '-_', '+/');
		$padding = strlen($payload) % 4;
		if ($padding > 0) {
			$payload .= str_repeat('=', 4 - $padding);
		}
		$decoded = base64_decode($payload, true);
		$claims = $decoded === false ? null : json_decode($decoded, true);
		if (!is_array($claims)) {
			throw new \RuntimeException('Azure B2C returned an invalid ID token.');
		}

		$nonce = $_SESSION['open_id_nonce'] ?? '';
		if (!is_string($nonce) || $nonce === ''
				|| !is_string($claims['nonce'] ?? null)
				|| !hash_equals($nonce, $claims['nonce'])) {
			throw new \RuntimeException('Azure B2C ID token nonce validation failed.');
		}

		$audiences = $claims['aud'] ?? [];
		if (is_string($audiences)) {
			$audiences = [$audiences];
		}
		if (!is_array($audiences) || !in_array($this->client_id, $audiences, true)
				|| (count($audiences) > 1
					&& ($claims['azp'] ?? '') !== $this->client_id)) {
			throw new \RuntimeException('Azure B2C ID token audience validation failed.');
		}

		if (!is_string($claims['iss'] ?? null)
				|| rtrim($claims['iss'], '/') !== rtrim($this->issuer, '/')) {
			throw new \RuntimeException('Azure B2C ID token issuer validation failed.');
		}
		if (!is_numeric($claims['exp'] ?? null) || (int)$claims['exp'] < time()) {
			throw new \RuntimeException('Azure B2C ID token has expired.');
		}
		if (isset($claims['nbf']) && (!is_numeric($claims['nbf'])
				|| (int)$claims['nbf'] > time() + 60)) {
			throw new \RuntimeException('Azure B2C ID token is not yet valid.');
		}

		return $claims;
	}

	public static function get_banner_image(settings $settings): string {
		$banner = $settings->get('open_id', 'microsoft_image', '');
		if (!is_string($banner) || $banner === '') {
			$banner = $settings->get('open_id', 'azure_b2c_image', '');
		}
		if (is_string($banner) && $banner !== '' && is_file($banner)
				&& @getimagesize($banner) !== false) {
			$data = file_get_contents($banner);
			if ($data !== false) {
				$data = base64_encode($data);
				return "<img src='data:image/png;base64,$data' alt='Sign-in Using Microsoft'/>";
			}
		}

		return 'Sign-in Using Microsoft';
	}

	private function get_setting(settings $settings, string $name): string {
		$value = $settings->get('open_id', $name, '');
		return is_string($value) ? trim($value) : '';
	}

	private function is_https_url(string $url): bool {
		$parts = parse_url($url);
		return is_array($parts)
			&& strtolower($parts['scheme'] ?? '') === 'https'
			&& !empty($parts['host']);
	}

	private function clear_auth_state(): void {
		unset(
			$_SESSION['open_id_action'],
			$_SESSION['open_id_state'],
			$_SESSION['open_id_code_verifier'],
			$_SESSION['open_id_nonce'],
			$_SESSION['open_id_authorize']
		);
	}
}
