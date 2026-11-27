<?php
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Christian Scheller · keyleash
/**
 * keyleash für bestehende WordPress-Installationen (eingerichtet von deploy/wp-keyleash.sh).
 * keyleash for existing WordPress installations (set up by deploy/wp-keyleash.sh).
 *
 * WordPress meldet sich bei der Datenbank mit einem Kurzzeit-Zertifikat an, das der
 * keyleash-Agent nur mit gültigem TPM-Ticket erhält. Betriebsart (wp-config.php, KEYLEASH_MODE):
 *   observe    Zertifikat zuerst; schlägt es fehl, Ersatzanmeldung mit dem bisherigen
 *              Passwort und Meldung an syslog (Einführungsphase: nichts fällt aus)
 *   enforce    nur Zertifikat; ohne gültiges Zertifikat keine Datenbank
 *   breakglass nur Passwort (Notzugang), jede Verbindung wird an syslog gemeldet
 *
 * Konstanten: KEYLEASH_DB_TLS_DIR (Ordner mit current/{key,cert}.pem), KEYLEASH_DB_USER
 * (Konto mit Zertifikat), optional KEYLEASH_DB_SERVER_CA (Zertifikat des DB-Servers prüfen).
 */
class keyleash_wpdb extends wpdb {
	private function keyleash_log( $event, $detail ) {
		if ( function_exists( 'openlog' ) ) {
			openlog( 'keyleash-wp', LOG_PID, LOG_AUTH );
			syslog( LOG_WARNING, wp_json_encode( array( 'event' => $event, 'db_host' => DB_HOST, 'detail' => $detail ) ) );
			closelog();
		}
	}

	private function keyleash_host() {
		$host = DB_HOST; $port = 3306;
		if ( preg_match( '/^\[?([^\]]+?)\]?:(\d+)$/', $host, $m ) ) { $host = $m[1]; $port = (int) $m[2]; }
		if ( 'localhost' === $host ) { $host = '127.0.0.1'; }   // TLS braucht TCP, kein Unix-Socket
		return array( $host, $port );
	}

	private function keyleash_connect_cert() {
		clearstatcache( true );
		$gen = @readlink( KEYLEASH_DB_TLS_DIR . '/current' );
		$dir = KEYLEASH_DB_TLS_DIR . '/' . ( $gen ? basename( $gen ) : 'current' ) . '/';
		list( $host, $port ) = $this->keyleash_host();
		$verify = defined( 'KEYLEASH_DB_SERVER_CA' ) && KEYLEASH_DB_SERVER_CA;
		$dbh = mysqli_init();
		mysqli_ssl_set( $dbh, $dir . 'key.pem', $dir . 'cert.pem', $verify ? KEYLEASH_DB_SERVER_CA : null, null, null );
		$flags = MYSQLI_CLIENT_SSL | ( $verify ? 0 : MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT );
		$ok = @mysqli_real_connect( $dbh, $host, KEYLEASH_DB_USER, '', null, $port, null, $flags );
		return $ok ? $dbh : mysqli_connect_error();
	}

	private function keyleash_connect_password() {
		list( $host, $port ) = $this->keyleash_host();
		$dbh = mysqli_init();
		$ok = @mysqli_real_connect( $dbh, $host, DB_USER, DB_PASSWORD, null, $port, null, 0 );
		return $ok ? $dbh : mysqli_connect_error();
	}

	public function db_connect( $allow_bail = true ) {
		$this->is_mysql = true;
		mysqli_report( MYSQLI_REPORT_OFF );
		$mode = defined( 'KEYLEASH_MODE' ) ? KEYLEASH_MODE : 'enforce';
		$res = null;
		if ( 'breakglass' === $mode ) {
			$res = $this->keyleash_connect_password();
			$this->keyleash_log( 'db_breakglass_login', is_string( $res ) ? $res : 'ok' );
		} else {
			$res = $this->keyleash_connect_cert();
			if ( is_string( $res ) && 'observe' === $mode && DB_PASSWORD !== '' ) {
				$this->keyleash_log( 'db_fallback_login', $res );
				$res = $this->keyleash_connect_password();
			}
		}
		if ( is_string( $res ) ) {
			$GLOBALS['keyleash_db_error'] = $res;
			$this->dbh = null;
			if ( $allow_bail ) {
				dead_db();
			}
			return false;
		}
		$this->dbh = $res;
		$this->has_connected = true;
		$this->set_charset( $this->dbh );
		$this->ready = true;
		$this->set_sql_mode();
		$this->select( $this->dbname, $this->dbh );
		return true;
	}
}
$wpdb = new keyleash_wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
