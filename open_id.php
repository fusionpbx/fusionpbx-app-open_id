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
 * Software distributed under the License is distributed on an "AS IS" basis,
 * WITHOUT WARRANTY OF ANY KIND, either express or implied. See the License
 * for the specific language governing rights and limitations under the
 * License.
 *
 * The Original Code is FusionPBX
 *
 * The Initial Developer of the Original Code is
 * Mark J Crane <markjcrane@fusionpbx.com>
 * Portions created by the Initial Developer are Copyright (C) 2008-2025
 * the Initial Developer. All Rights Reserved.
 *
 * Contributor(s):
 * Mark J Crane <markjcrane@fusionpbx.com>
 * Tim Fry <tim@fusionpbx.com>
 */

require_once dirname(__DIR__, 2) . '/resources/require.php';
require_once __DIR__ . '/resources/classes/intsol_provisioning.php';

if (intsol_provisioning::is_callback_request()) {
	try {
		$provisioning = new intsol_provisioning();
		$provisioning->handle_callback();
	} catch (\Throwable $e) {
		error_log('OpenID provisioning callback failed: ' . $e->getMessage());
		intsol_provisioning::clear_transaction();
		intsol_provisioning::render_error(
			'Provisioning could not be completed. Check the server log for details.',
			500
		);
	}
	exit;
}

//redirect to open_id authentication
if ((isset($_GET['action']) || !empty($_SESSION['open_id_action']))
		&& $settings->get('open_id', 'enabled', false)) {

	//decode url
	$requested_authenticator = isset($_GET['action'])
		? $_GET['action']
		: $_SESSION['open_id_action'];
	if (!is_string($requested_authenticator)) {
		exit();
	}
	$open_id_authenticator = urldecode($requested_authenticator);

	//sanitize the name like auto_loader
	$open_id_authenticator = preg_replace('/[^a-zA-Z0-9_]/', '', $open_id_authenticator);

	//only allow authenticators that are enabled in the open_id methods setting
	$methods = $settings->get('open_id', 'methods', []);
	if (!is_array($methods) || !in_array($open_id_authenticator, $methods, true)) {
		exit();
	}

	//make sure the class exists
	if (!class_exists($open_id_authenticator)) {
		exit();
	}

	//create the authenticator, fail closed on a misconfiguration unless errors are being shown for debugging
	$suppress_errors = $settings->get('open_id', 'suppress_errors', true);
	try {
		$authenticator = new $open_id_authenticator();
	} catch (\Throwable $e) {
		if (!$suppress_errors) { throw $e; }
		exit();
	}

	//make sure it implements the open_id_authenticator
	if (!($authenticator instanceof open_id_authenticator)) {
		exit();
	}

	//get the result array from the authenticator
	$result = $authenticator->authenticate();

	//only create a session when the authenticator has authorized the user
	if (!empty($result) && !empty($result['authorized'])) {
		//OIDC authenticators may return only the mapped claim. Database login
		//also returns contact_uuid and user_email, which applications use when
		//building domain-specific dashboard data.
		global $database;
		if (isset($database) && $database instanceof database
				&& !empty($result['domain_uuid'])
				&& !empty($result['user_uuid'])) {
			$sql = "select u.contact_uuid, u.user_email "
				. "from v_users u "
				. "where u.domain_uuid = :domain_uuid "
				. "and u.user_uuid = :user_uuid "
				. "and (u.user_enabled = true or u.user_enabled is null)";
			$parameters = [
				'domain_uuid' => $result['domain_uuid'],
				'user_uuid' => $result['user_uuid'],
			];
			$user_row = $database->select($sql, $parameters, 'row');
			if (is_array($user_row)) {
				$result['contact_uuid'] = $user_row['contact_uuid'] ?? null;
				if (!empty($user_row['user_email'])) {
					$result['user_email'] = $user_row['user_email'];
				}
			}

			if (!empty($result['contact_uuid'])
					&& file_exists(dirname(__DIR__, 2) . '/core/contacts/')) {
				$contact_sql = "select c.contact_organization, "
					. "c.contact_name_given, c.contact_name_family, "
					. "a.contact_attachment_uuid "
					. "from v_contacts c "
					. "left outer join v_contact_attachments a "
					. "on c.contact_uuid = a.contact_uuid "
					. "and a.attachment_primary = true "
					. "where c.contact_uuid = :contact_uuid "
					. "and c.domain_uuid = :domain_uuid";
				$contact_parameters = [
					'contact_uuid' => $result['contact_uuid'],
					'domain_uuid' => $result['domain_uuid'],
				];
				$contact_row = $database->select(
					$contact_sql,
					$contact_parameters,
					'row'
				);
				if (is_array($contact_row)) {
					$result['contact_organization']
						= $contact_row['contact_organization'] ?? null;
					$result['contact_name_given']
						= $contact_row['contact_name_given'] ?? null;
					$result['contact_name_family']
						= $contact_row['contact_name_family'] ?? null;
					$result['contact_image']
						= $contact_row['contact_attachment_uuid'] ?? null;
				}
			}
		}

		//create the user session with domain and user settings, matching the
		//database authentication plugin instead of using the global pre-login
		//settings object.
		global $database;
		$session_settings = $settings;
		if (isset($database) && $database instanceof database
				&& !empty($result['domain_uuid'])
				&& !empty($result['user_uuid'])) {
			$session_settings = new settings([
				'database' => $database,
				'domain_uuid' => $result['domain_uuid'],
				'user_uuid' => $result['user_uuid'],
			]);
		}
		authentication::create_user_session($result, $session_settings);

		//Hydrate domain settings directly. Dashboard widgets consume session
		//settings such as intsol/wave_customer_id/text, and OIDC callbacks
		//must provide the same settings that database login creates.
		if (isset($database) && $database instanceof database
				&& !empty($_SESSION['domain_uuid'])) {
			$sql = "select domain_setting_name, domain_setting_category, "
				. "domain_setting_subcategory, domain_setting_value "
				. "from v_domain_settings "
				. "where domain_uuid = :domain_uuid "
				. "and domain_setting_enabled = true";
			$parameters = [
				'domain_uuid' => $_SESSION['domain_uuid'],
			];
			$domain_settings = $database->select($sql, $parameters, 'all');
			if (is_array($domain_settings)) {
				foreach ($domain_settings as $row) {
					$name = (string)($row['domain_setting_name'] ?? '');
					$category = (string)($row['domain_setting_category'] ?? '');
					$subcategory
						= (string)($row['domain_setting_subcategory'] ?? '');
					$value = $row['domain_setting_value'] ?? null;
					if ($category === '' || $value === null) {
						continue;
					}
					if ($subcategory === '') {
						if ($name === 'array') {
							$_SESSION[$category][] = $value;
						} else {
							$_SESSION[$category][$name] = $value;
						}
					} elseif ($name === 'array') {
						$_SESSION[$category][$subcategory][] = $value;
					} else {
						$_SESSION[$category][$subcategory][$name] = $value;
					}
				}
			}
		}

		//Ensure the standard session aliases are populated after session creation.
		//The OIDC result is validated and stored by create_user_session(), but
		//dashboard widgets also read top-level and authentication-plugin values.
		if (!empty($_SESSION['domain_uuid'])
				&& !empty($_SESSION['domain_name'])
				&& !empty($_SESSION['user_uuid'])
				&& is_array($_SESSION['user'] ?? null)) {
			$_SESSION['username'] = (string)($result['username'] ?? $_SESSION['username'] ?? '');
			$_SESSION['user_email'] = (string)($result['user_email'] ?? $_SESSION['user_email'] ?? '');
			$_SESSION['user']['username'] = $_SESSION['username'];
			$_SESSION['user']['domain_uuid'] = $_SESSION['domain_uuid'];
			$_SESSION['user']['domain_name'] = $_SESSION['domain_name'];
			$_SESSION['user']['user_uuid'] = $_SESSION['user_uuid'];
			$_SESSION['context'] = $_SESSION['domain_name'];
			$_SESSION['domain_parent_uuid'] = $_SESSION['domain_uuid'];
			$_SESSION['authorized'] = true;

			$plugin_name = (string)($result['plugin'] ?? $open_id_authenticator);
			$_SESSION['authentication']['plugin'][$plugin_name] = $result;
			$_SESSION['authentication']['plugin'][$plugin_name]['authorized'] = true;
			if (!isset($_SESSION['authentication']['methods'])
					|| !is_array($_SESSION['authentication']['methods'])) {
				$_SESSION['authentication']['methods'] = [];
			}
			if (!in_array($plugin_name, $_SESSION['authentication']['methods'], true)) {
				$_SESSION['authentication']['methods'][] = $plugin_name;
			}
		}

		//redirect to landing page
		$landing_page = $settings->get('login', 'destination', '/core/dashboard');
		header('Location: ' . $landing_page);

		//finished successfully
		exit();
	}
}

exit;
