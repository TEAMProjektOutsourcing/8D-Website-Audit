# 8D Website Audit

Nicht-destruktives Python/Playwright-Audit für login-geschützte 8D-Webanwendungen.

Das Tool crawlt interne GET-Seiten nach erfolgreichem Login und kann zusätzlich bewusst öffentliche SEO-Seiten prüfen. Es erzeugt einen HTML- und JSON-Bericht sowie Screenshots.

## Geprüfte Bereiche

- Login und Seitenerreichbarkeit
- HTTP 4xx/5xx
- fehlerhafte CSS-/JS-/Bild-/API-Ressourcen
- JavaScript Console Errors und unbehandelte JS-Fehler
- TTFB und DOMContentLoaded
- Seitentitel, Meta Description, H1, `lang`, Viewport
- `robots` / `noindex` und Canonical
- HTTPS Security Headers (HSTS, CSP, `nosniff`, Referrer-Policy, Permissions-Policy)
- Session-Cookie-Flags
- Mixed Content
- POST-Formulare auf erkennbare CSRF-Tokens
- Passwortformulare auf unsichere GET-Methode
- einfache konfigurierbare Funktionschecks

## Bewusst nicht enthalten

Dieses Projekt ist **kein Penetrationstest** und führt keine destruktiven Tests aus. Es versucht insbesondere nicht:

- SQL-Injection
- XSS-Payloads
- Brute Force / Passwort-Raten
- CSRF-Angriffe
- Datei-Upload-Angriffe
- Rechte-Eskalation
- Löschen oder Ändern produktiver Daten

## Installation unter Windows

```powershell
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium
```

Danach:

```powershell
Copy-Item .env.example .env
```

Die lokale `.env` mit Ziel-URL und einem **eigenen Testbenutzer** ausfüllen. Anschließend:

```powershell
python audit_8d_site.py
```

## Ausgabe

Standardmäßig:

```text
audit-report/
├── audit-report.html
├── audit-report.json
└── screenshots/
```

## Sicherheit

Die `.env` enthält Zugangsdaten und wird durch `.gitignore` ausgeschlossen. Audit-Berichte und Screenshots werden ebenfalls nicht versioniert, da sie interne URLs oder Inhalte enthalten können.

Für Produktivsysteme sollte ein separater Testbenutzer mit möglichst geringen Rechten verwendet werden.

### TLS-Diagnose

`AUDIT_IGNORE_HTTPS_ERRORS=true` ist ausschließlich als kurzfristige Diagnosehilfe gedacht. Wenn diese Option aktiv ist, wird dies im Audit als **HIGH-Sicherheitsfinding** ausgewiesen.

## Konfiguration

Wichtige Variablen stehen vollständig in `.env.example`. Öffentliche SEO-Seiten können über `AUDIT_PUBLIC_INDEX_PATHS` festgelegt werden. Alle anderen Seiten werden bei `AUDIT_EXPECT_NOINDEX=true` als interne Anwendung behandelt.

## Hinweis zum Score

Der Score ist eine technische Heuristik für wiederholbare Vorher-/Nachher-Vergleiche. Er ersetzt weder einen manuellen Funktionstest noch einen professionellen Penetrationstest.
