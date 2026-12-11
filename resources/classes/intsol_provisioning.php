<?php

class intsol_provisioning {

	const SESSION_KEY = 'intsol_provisioning';
	const TRANSACTION_TTL = 600;

	private $settings;
	private $database;

	public function __construct() {
		global $settings;

		if (!($settings instanceof settings)) {
			throw new \RuntimeException('FusionPBX settings are unavailable.');
		}

		$this->settings = $settings;
		$this->database = $settings->database();
		if (!($this->database instanceof database)) {
			throw new \RuntimeException('The FusionPBX settings database is unavailable.');
		}
	}

	public static function is_callback_request(): bool {
		$transaction = $_SESSION[self::SESSION_KEY] ?? null;
		if (!is_array($transaction) || empty($transaction['stage'])) {
			return false;
		}

		if ($transaction['stage'] === 'select') {
			if (($_GET['provision'] ?? '') === 'select') {
				return true;
			}

			$token = $_POST['selection_token'] ?? '';
			return is_string($token)
				&& !empty($transaction['selection_token'])
				&& hash_equals($transaction['selection_token'], $token);
		}

		if ($transaction['stage'] !== 'authorize') {
			return false;
		}

		$state = $_GET['state'] ?? '';
		if (is_string($state) && !empty($transaction['state'])
				&& hash_equals($transaction['state'], $state)) {
			return true;
		}

		$action = $_GET['action'] ?? '';
		if (is_string($action)
				&& preg_match('/^open_id_azure_b2c_provision(?:_dev)?$/', $action)) {
			return true;
		}

		$open_id_state = $_SESSION['open_id_state'] ?? '';
		if (is_string($state) && is_string($open_id_state)
				&& $open_id_state !== '' && hash_equals($open_id_state, $state)) {
			return false;
		}

		return is_string($state) && $state !== '';
	}

	public function start(int $port): void {
		$config = $this->get_config();
		$metadata = $this->load_discovery($config);
		$state = $this->base64url_encode(random_bytes(32));
		$verifier = $this->base64url_encode(random_bytes(32));
		$nonce = $this->base64url_encode(random_bytes(32));
		$challenge = $this->base64url_encode(hash('sha256', $verifier, true));

		$_SESSION[self::SESSION_KEY] = [
			'stage' => 'authorize',
			'created_at' => time(),
			'port' => $port,
			'state' => $state,
			'verifier' => $verifier,
			'nonce' => $nonce,
			'redirect_uri' => $config['redirect_uri'],
		];

		$params = [
			'client_id' => $config['client_id'],
			'redirect_uri' => $config['redirect_uri'],
			'response_type' => 'code',
			'response_mode' => 'query',
			'scope' => 'openid email profile',
			'state' => $state,
			'nonce' => $nonce,
			'code_challenge' => $challenge,
			'code_challenge_method' => 'S256',
			'prompt' => 'login',
		];

		header('Cache-Control: no-store, private');
		header('Location: ' . $metadata['authorization_endpoint'] . '?'
			. http_build_query($params, '', '&', PHP_QUERY_RFC3986));
		exit;
	}

	public function handle_callback(): void {
		$transaction = $_SESSION[self::SESSION_KEY] ?? null;
		if (!is_array($transaction)
				|| !isset($transaction['created_at'])
				|| time() - (int)$transaction['created_at'] > self::TRANSACTION_TTL) {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('The provisioning request expired. Start again from the phone.', 400);
			return;
		}

		if ($transaction['stage'] === 'select') {
			if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
				$this->handle_selection($transaction);
			} else {
				$this->render_selection($transaction);
			}
			return;
		}

		if ($transaction['stage'] !== 'authorize') {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('The provisioning request is not valid. Start again from the phone.', 400);
			return;
		}

		if (!isset($_GET['state']) || !is_string($_GET['state'])
				|| !hash_equals($transaction['state'], $_GET['state'])) {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('The identity response did not match the provisioning request.', 400);
			return;
		}

		if (!empty($_GET['error'])) {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('The identity provider did not complete sign-in.', 400);
			return;
		}

		$code = $_GET['code'] ?? '';
		if (!is_string($code) || $code === '') {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('The identity provider did not return an authorization code.', 400);
			return;
		}

		$_SESSION[self::SESSION_KEY]['stage'] = 'processing';
		$config = $this->get_config();
		$metadata = $this->load_discovery($config);
		$tokens = $this->exchange_code($config, $metadata, $transaction, $code);
		$id_token_claims = $this->decode_id_token($tokens['id_token']);

		if (!isset($id_token_claims['nonce'])
				|| !is_string($id_token_claims['nonce'])
				|| !hash_equals($transaction['nonce'], $id_token_claims['nonce'])) {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('The identity response could not be verified.', 400);
			return;
		}

		$claim_name = $config['claim_name'];
		$identity = $id_token_claims[$claim_name] ?? null;
		if (!is_string($identity) || trim($identity) === '') {
			$identity = null;
			if (!empty($metadata['userinfo_endpoint'])
					&& !empty($tokens['access_token'])
					&& is_string($tokens['access_token'])) {
				$claims = $this->get_user_info($metadata, $tokens['access_token']);
				$identity = $claims[$claim_name] ?? null;
			}
			if (!is_string($identity) || trim($identity) === '') {
				unset($_SESSION[self::SESSION_KEY]);
				self::render_error(
					'The identity provider did not return the configured account claim.',
					400
				);
				return;
			}
		}

		$rows = $this->find_extensions($config['table_field'], trim($identity));
		if (!$rows) {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('No enabled phone extension matches this signed-in account.', 404);
			return;
		}

		if (count($rows) === 1) {
			unset($_SESSION[self::SESSION_KEY]);
			$this->deliver_payload($rows[0], (int)$transaction['port']);
			return;
		}

		$candidate_uuids = [];
		foreach ($rows as $row) {
			if (!empty($row['extension_uuid'])) {
				$candidate_uuids[] = (string)$row['extension_uuid'];
			}
		}

		if (!$candidate_uuids) {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('No selectable phone extensions were found for this account.', 404);
			return;
		}

		$selection_token = $this->base64url_encode(random_bytes(32));
		$_SESSION[self::SESSION_KEY] = [
			'stage' => 'select',
			'created_at' => (int)$transaction['created_at'],
			'port' => (int)$transaction['port'],
			'table_field' => $config['table_field'],
			'claim_name' => $claim_name,
			'identity' => trim($identity),
			'candidate_uuids' => $candidate_uuids,
			'selection_token' => $selection_token,
		];

		header('Cache-Control: no-store, private');
		header('Location: open_id.php?provision=select');
		exit;
	}

	public static function render_error(string $message, int $status = 400): void {
		http_response_code($status);
		header('Content-Type: text/html; charset=UTF-8');
		header('Cache-Control: no-store, private');
		$safe_message = htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
		global $settings;
		if (!($settings instanceof settings)) {
			echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
				. '<meta name="viewport" content="width=device-width, initial-scale=1">'
				. '<title>Provisioning</title></head><body>'
				. '<main><h1>Provisioning could not continue</h1><p>'
				. $safe_message . '</p></main></body></html>';
			return;
		}

		self::render_login_page_start(
			$settings,
			'Provisioning',
			'Provisioning could not continue'
		);
		echo '<p class="alert alert-danger" role="alert">'
			. $safe_message . '</p>';
		self::render_login_page_end($settings);
	}

	public static function clear_transaction(): void {
		unset($_SESSION[self::SESSION_KEY]);
	}

	private static function render_login_page_start(
		settings $settings,
		string $title,
		string $heading
	): void {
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

	private static function render_login_page_end(settings $settings): void {
		echo '</div></div></div>';
		$footer = $settings->get('theme', 'footer', '');
		if (is_string($footer) && $footer !== '') {
			echo '<div id="footer_login"><span class="footer">' . $footer
				. '</span></div>';
		}
		echo '</body></html>';
	}

	private function get_config(): array {
		$client_id = $this->get_setting('azure_b2c_client_id');
		$client_secret = $this->get_setting('azure_b2c_client_secret');
		$tenant = $this->get_setting('azure_b2c_tenant');
		$policy = $this->get_setting('azure_b2c_policy');
		$redirect_uri = $this->get_setting('azure_b2c_redirect_uri');
		$mapping = $this->get_setting('azure_b2c_provision_username_mapping');

		if ($client_id === '' || $client_id === 'default'
				|| $client_secret === '' || $client_secret === 'default') {
			throw new \RuntimeException('Azure B2C client credentials are not configured.');
		}
		if ($tenant === '' || $tenant === 'default' || $policy === '' || $policy === 'default') {
			throw new \RuntimeException('Azure B2C tenant and policy are not configured.');
		}
		if (!preg_match('/^[a-zA-Z0-9.-]+$/', $tenant)
				|| !preg_match('/^[a-zA-Z0-9_-]+$/', $policy)) {
			throw new \RuntimeException('Azure B2C tenant or policy contains invalid characters.');
		}

		$domain_name = $_SESSION['domain_name'] ?? '';
		if ($domain_name !== '') {
			$redirect_uri = str_replace('{$domain_name}', $domain_name, $redirect_uri);
		}
		if (strpos($redirect_uri, '{$domain_name}') !== false
				|| strpos($redirect_uri, '{$plugin}') !== false) {
			throw new \RuntimeException('The Azure B2C redirect URI has an unresolved placeholder.');
		}

		if (!$this->is_https_url($redirect_uri)) {
			throw new \RuntimeException('The Azure B2C redirect URI must be an HTTPS URL.');
		}

		$mapping_parts = explode('=', $mapping, 2);
		if (count($mapping_parts) !== 2) {
			throw new \RuntimeException(
				'Set the provisioning claim mapping as identity_claim=extension_column.'
			);
		}

		$claim_name = trim($mapping_parts[0]);
		$table_field = trim($mapping_parts[1]);
		if (!preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $claim_name)) {
			throw new \RuntimeException('The mapped identity claim name is invalid.');
		}
		if (!preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $table_field)) {
			throw new \RuntimeException('The mapped extension column name is invalid.');
		}
		if (!$this->database->column_exists(database::TABLE_PREFIX . 'extensions', $table_field)) {
			throw new \RuntimeException(
				'The configured extension column "' . $table_field . '" was not found in v_extensions.'
			);
		}

		return [
			'client_id' => $client_id,
			'client_secret' => $client_secret,
			'tenant' => $tenant,
			'policy' => $policy,
			'redirect_uri' => $redirect_uri,
			'claim_name' => $claim_name,
			'table_field' => $table_field,
		];
	}

	private function get_setting(string $name): string {
		$value = $this->settings->get('open_id', $name, '');
		return is_string($value) ? trim($value) : '';
	}

	private function load_discovery(array $config): array {
		$tenant = rawurlencode($config['tenant']);
		$policy = rawurlencode($config['policy']);
		$url = "https://{$config['tenant']}.b2clogin.com/{$tenant}.onmicrosoft.com/"
			. "{$policy}/v2.0/.well-known/openid-configuration";
		$metadata = $this->request_json($url);

		foreach (['authorization_endpoint', 'token_endpoint'] as $name) {
			if (empty($metadata[$name]) || !$this->is_https_url($metadata[$name])) {
				throw new \RuntimeException(
					'Azure B2C discovery returned an invalid HTTPS endpoint: ' . $name . '.'
				);
			}
		}
		if (!empty($metadata['userinfo_endpoint'])
				&& !$this->is_https_url($metadata['userinfo_endpoint'])) {
			throw new \RuntimeException(
				'Azure B2C discovery returned an invalid HTTPS endpoint: userinfo_endpoint.'
			);
		}

		return $metadata;
	}

	private function exchange_code(
		array $config,
		array $metadata,
		array $transaction,
		string $code
	): array {
		$tokens = $this->request_json(
			$metadata['token_endpoint'],
			[
				'grant_type' => 'authorization_code',
				'client_id' => $config['client_id'],
				'client_secret' => $config['client_secret'],
				'code' => $code,
				'redirect_uri' => $transaction['redirect_uri'],
				'code_verifier' => $transaction['verifier'],
				'scope' => 'openid email profile',
			]
		);

		if (empty($tokens['id_token']) || !is_string($tokens['id_token'])) {
			$keys = implode(', ', array_keys($tokens));
			throw new \RuntimeException(
				'Azure B2C token response did not contain an ID token. Returned fields: ' . $keys
			);
		}

		return $tokens;
	}

	private function get_user_info(array $metadata, string $access_token): array {
		return $this->request_json($metadata['userinfo_endpoint'], null, $access_token);
	}

	private function request_json(
		string $url,
		?array $post_data = null,
		?string $access_token = null
	): array {
		$headers = ['Accept: application/json'];
		if ($access_token !== null) {
			$headers[] = 'Authorization: Bearer ' . $access_token;
		}

		$curl = curl_init($url);
		if ($curl === false) {
			throw new \RuntimeException('Unable to initialize the identity provider request.');
		}

		$options = [
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_CONNECTTIMEOUT => 10,
			CURLOPT_TIMEOUT => 20,
			CURLOPT_HTTPHEADER => $headers,
			CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2,
		];
		if ($post_data !== null) {
			$options[CURLOPT_POST] = true;
			$options[CURLOPT_POSTFIELDS] = http_build_query(
				$post_data,
				'',
				'&',
				PHP_QUERY_RFC3986
			);
			$headers[] = 'Content-Type: application/x-www-form-urlencoded';
			$options[CURLOPT_HTTPHEADER] = $headers;
		}

		curl_setopt_array($curl, $options);
		$response = curl_exec($curl);
		$status = (int)curl_getinfo($curl, CURLINFO_HTTP_CODE);
		$error = curl_error($curl);
		curl_close($curl);

		if ($response === false) {
			throw new \RuntimeException('Identity provider request failed: ' . $error);
		}
		if ($status < 200 || $status >= 300) {
			$error_data = json_decode($response, true);
			$provider_error = '';
			if (is_array($error_data) && is_string($error_data['error'] ?? null)) {
				$provider_error = $error_data['error'];
				$description = $error_data['error_description'] ?? '';
				if (is_string($description) && $description !== '') {
					$description = preg_replace('/[\r\n\t]+/', ' ', $description);
					$provider_error .= ': ' . substr($description, 0, 300);
				}
			}
			throw new \RuntimeException('Identity provider returned HTTP ' . $status
				. ($provider_error !== '' ? ' (' . $provider_error . ')' : '') . '.');
		}

		$data = json_decode($response, true);
		if (!is_array($data)) {
			throw new \RuntimeException('Identity provider returned invalid JSON.');
		}

		return $data;
	}

	private function decode_id_token(string $id_token): array {
		$parts = explode('.', $id_token);
		if (count($parts) !== 3) {
			return [];
		}

		$payload = strtr($parts[1], '-_', '+/');
		$padding = strlen($payload) % 4;
		if ($padding > 0) {
			$payload .= str_repeat('=', 4 - $padding);
		}
		$decoded = base64_decode($payload, true);
		if ($decoded === false) {
			return [];
		}

		$claims = json_decode($decoded, true);
		return is_array($claims) ? $claims : [];
	}

	private function find_extensions(
		string $table_field,
		string $identity,
		?string $uuid = null
	): array {
		$sql = "SELECT DISTINCT e.extension_uuid, e.domain_uuid, d.domain_name, "
			. "e.effective_caller_id_name, e.extension, e.password, "
			. "CASE WHEN v.voicemail_password IS NULL THEN '' "
			. "ELSE CONCAT('*97,,', v.voicemail_password, '#') END AS voicemail_number, "
			. "CASE WHEN vs.voicemail_id IS NULL THEN '' "
			. "ELSE CONCAT('Shared VM;voicemail+', vs.voicemail_id, ',,', "
			. "vs.voicemail_password, '#;call;;1') END AS secondary_voicemail "
			. "FROM v_extensions e "
			. "JOIN v_domains d ON e.domain_uuid = d.domain_uuid "
			. "LEFT JOIN v_voicemails v ON v.domain_uuid = d.domain_uuid "
			. "AND v.voicemail_id = e.extension AND v.voicemail_enabled = 'true' "
			. "LEFT JOIN v_voicemails vs ON vs.domain_uuid = d.domain_uuid "
			. "AND vs.voicemail_id = e.outbound_caller_id_number "
			. "AND vs.voicemail_enabled = 'true' "
			. "WHERE e.enabled = 'true' "
			. "AND LOWER(e.{$table_field}) = LOWER(:value)";
		$params = ['value' => $identity];

		if ($uuid !== null) {
			$sql .= ' AND e.extension_uuid = :extension_uuid';
			$params['extension_uuid'] = $uuid;
		}

		return $this->database->select($sql, $params, 'all');
	}

	private function handle_selection(array $transaction): void {
		$token = $_POST['selection_token'] ?? '';
		if (!is_string($token) || empty($transaction['selection_token'])
				|| !hash_equals($transaction['selection_token'], $token)) {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('The extension selection could not be verified.', 400);
			return;
		}

		$uuid = $_POST['extension_uuid'] ?? '';
		if (!is_string($uuid) || !in_array($uuid, $transaction['candidate_uuids'], true)) {
			self::render_error('Choose one of the extensions listed for this account.', 400);
			return;
		}

		$rows = $this->find_extensions(
			$transaction['table_field'],
			$transaction['identity'],
			$uuid
		);
		if (count($rows) !== 1) {
			unset($_SESSION[self::SESSION_KEY]);
			self::render_error('The selected extension is no longer available.', 404);
			return;
		}

		$port = (int)$transaction['port'];
		unset($_SESSION[self::SESSION_KEY]);
		$this->deliver_payload($rows[0], $port);
	}

	private function render_selection(array $transaction): void {
		$rows = $this->find_extensions(
			$transaction['table_field'],
			$transaction['identity']
		);
		$allowed = $transaction['candidate_uuids'];
		$selection_token = htmlspecialchars(
			$transaction['selection_token'],
			ENT_QUOTES | ENT_SUBSTITUTE,
			'UTF-8'
		);

		header('Content-Type: text/html; charset=UTF-8');
		header('Cache-Control: no-store, private');
		self::render_login_page_start(
			$this->settings,
			'Select phone extension',
			'Select your phone extension'
		);
		echo '<form method="post" action="open_id.php">';

		foreach ($rows as $row) {
			$uuid = (string)($row['extension_uuid'] ?? '');
			if (!in_array($uuid, $allowed, true)) {
				continue;
			}
			$label = (string)$row['extension'] . '@' . (string)$row['domain_name'];
			$safe_uuid = htmlspecialchars($uuid, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
			$safe_label = htmlspecialchars($label, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
			echo '<label class="login_text" style="display:block;text-align:left;'
				. 'margin:12px 0;cursor:pointer"><input type="radio" '
				. 'name="extension_uuid" value="' . $safe_uuid
				. '" required> ' . $safe_label . '</label>';
		}

		echo '<input type="hidden" name="selection_token" value="' . $selection_token . '">'
			. '<button class="btn" type="submit">Continue</button></form>';
		self::render_login_page_end($this->settings);
	}

	private function deliver_payload(array $row, int $port): void {
		$extension = (string)($row['extension'] ?? '');
		$domain_name = (string)($row['domain_name'] ?? '');
		$secondary_voicemail = (string)($row['secondary_voicemail'] ?? '');
		$payload = [
			'accounts' => [[
				'label' => (string)($row['effective_caller_id_name'] ?: $extension),
				'username' => $extension,
				'domain' => $domain_name,
				'server' => $domain_name,
				'proxy' => $domain_name,
				'transport' => 'tls',
				'srtp' => 'mandatory',
				'password' => (string)($row['password'] ?? ''),
				'voicemailNumber' => (string)($row['voicemail_number'] ?? ''),
			]],
			'settings' => new \stdClass(),
		];

		if ($secondary_voicemail !== '') {
			$payload['settings']->enableShortcuts = '1';
			$payload['settings']->shortcutsBottom = '1';
			$payload['shortcuts'] = [$secondary_voicemail];
		}

		$payload_json = json_encode(
			$payload,
			JSON_THROW_ON_ERROR | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
		);
		$safe_extension = htmlspecialchars(
			$extension . '@' . $domain_name,
			ENT_QUOTES | ENT_SUBSTITUTE,
			'UTF-8'
		);
		$port_json = json_encode($port, JSON_THROW_ON_ERROR);

		header('Content-Type: text/html; charset=UTF-8');
		header('Cache-Control: no-store, private');
		self::render_login_page_start(
			$this->settings,
			'Phone provisioning',
			'Phone provisioning'
		);
		echo '<p class="login_text">Sending the configuration for '
			. $safe_extension . ' to your phone.</p>'
			. '<p id="provisioning-status" class="alert alert-info" '
			. 'role="status" aria-live="polite">Connecting to the phone...</p>'
			. '<script>'
			. 'const payload = ' . $payload_json . ';'
			. 'const port = ' . $port_json . ';'
			. 'const status = document.getElementById("provisioning-status");'
			. 'fetch("http://127.0.0.1:" + port + "/", {'
			. 'method: "POST", headers: {"Content-Type": "application/json"},'
			. 'body: JSON.stringify(payload)'
			. '}).then(function (response) {'
			. 'if (!response.ok) { throw new Error("The phone returned HTTP " + response.status + "."); }'
			. 'status.className = "alert alert-success";'
			. 'status.textContent = "The phone accepted the configuration. You may close this page.";'
			. '}).catch(function (error) {'
			. 'status.className = "alert alert-danger";'
			. 'status.textContent = "Could not deliver the configuration: " + error.message;'
			. '});</script>';
		self::render_login_page_end($this->settings);
	}

	private function is_https_url(string $url): bool {
		$parts = parse_url($url);
		return is_array($parts) && ($parts['scheme'] ?? '') === 'https'
			&& !empty($parts['host']) && !preg_match('/[\r\n]/', $url);
	}

	private function base64url_encode(string $value): string {
		return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
	}
}
