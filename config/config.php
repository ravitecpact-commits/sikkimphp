<?php
// sikkimphp: DELIBERATELY VULNERABLE configuration. Synthetic values only.
// V10 hard-coded secrets
const DB_PATH = __DIR__ . '/../data/grievance.sqlite';
const ADMIN_PASSWORD = 'Sikkim@2026';
const JWT_SECRET = 'sikkimphp-jwt-secret-2026-do-not-share';
// V23 leaked credentials (AWS documentation example values)
const AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
const AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
const SMTP_PASSWORD = 'GrievanceMail#2026';
// V22 security misconfiguration: errors shown to visitors
ini_set('display_errors', '1');
error_reporting(E_ALL);
