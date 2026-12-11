=== SecureGlut ===
Contributors: appglut
Tags: security, firewall, login protection, hardening, activity log
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later

Login protection, firewall, hardening, security headers, activity log and core file integrity scan in one clean dashboard.

== Description ==

**Free features**

* Security dashboard with a score and checklist
* Login protection: attempt limiting, progressive lockouts, honeypot, lockout email
* Firewall: malicious query blocking, scanner user agents, risky HTTP methods, IP block list and allow list (CIDR)
* Hardening: file editor, XML-RPC, WordPress version, user enumeration, login errors, application passwords, directory browsing, sensitive files, PHP in uploads
* Security headers: X-Frame-Options, nosniff, Referrer-Policy
* Activity log (1–365 days retention) for logins, users, plugins, themes, lockouts and firewall blocks
* WordPress core file integrity scan against the official checksums

**SecureGlut Pro (separate add-on)**

* Two-factor authentication (TOTP) with recovery codes
* Custom login URL
* Password policy with breached-password check
* Session management (idle timeout, session limit)
* Malware scanner for plugins, themes and uploads
* HSTS, Content-Security-Policy, Permissions-Policy, COOP and CORP headers
* Rate limiting, regex user agent rules, REST API lockdown
* Log export (CSV), scheduled scans with email reports

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/` and activate it.
2. Open SecureGlut in the admin menu.

== Screenshots ==

1. Dashboard: security score, checklist and recent activity.
2. Login protection: attempt limits, progressive lockouts and honeypot.
3. Firewall: request filtering and IP block and allow lists.
4. Hardening: close common WordPress weak spots.
5. Security headers.
6. Activity log with filters and search.
7. WordPress core file integrity scan.
8. Settings.

== External services ==

This plugin does not connect to any external service and does not collect or send usage data.

== Changelog ==

= 1.0.0 =
* First release.
