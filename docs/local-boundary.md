# Task 14 – lokale Vertrauensgrenze (Linux, Python 3.11+)

Nur synthetischer Nachweis. Einstieg: `python3 -I -B -S examples/local_operator.py` aus einer vertrauenswürdigen angemeldeten Vordergrundsitzung mit eigenem Steuerterminal und getrennten MCP-Pipes auf stdin/stdout. Kein Listener, kein Konto, keine produktiven Schlüssel. Die anderen Beispiele und die Rust-API sind keine alternativen Zugänge zu dieser Sitzung.

## Identität und Zuständigkeit

Die Bedienidentität ist die bereits vom Betriebssystem authentifizierte lokale Login-Sitzung, nicht eine im JSON genannte Person. Der vertrauenswürdige Launcher startet zuerst `local_manager.py`. Dieser prüft beim Öffnen und bei jeder Entscheidung Linux `SCM_CREDENTIALS` (SO_PASSCRED): echte UID gleich eigener realer und effektiver UID, PID exakt der weiter lebende Launcher-Elternprozess. Keine Rolle aus Argumenten des MCP-Clients. Der Launcher prüft den Vordergrund des Steuerterminals, verwirft gepufferte Eingaben und verlangt pro Anfrage eine frische Eingabe. Das ist keine erneute Passwortprüfung und kein Nachweis einer individuellen Person bei geteiltem oder entsperrtem Login.

Erst nach erfolgreichem Öffnen erzeugt die Verwaltung einen eigenen flüchtigen Store mit einem zufälligen synthetischen 32-Byte-Eintrag. Erst danach startet der Launcher `managed_stdio.py` als separaten MCP-Prozess, mit leerer Umgebung, eigener Sitzung, geschlossenen Fremd-Deskriptoren und nur seinem IPC-Endpunkt neben Standard-I/O. Weder Store noch Freigabezustand existieren im Launcher oder im Agenten. Kein Dateipfad, Export, Token, Callback zum Agenten oder wiederverwendbarer Grant. Verwaltung und Launcher setzen PR_SET_DUMPABLE=0; bei Fehler kein Start. Reguläres Ende überschreibt den Slot, kein garantierter Speicherschutz gegen Swap oder privilegierte Zugriffe.

## Serielle Schnittstelle v1

Zwei unbenannte AF_UNIX/SOCK_SEQPACKET-Paare, je Paket bis 128 Byte, exakter ASCII-Vergleich. Die Endpunkte werden beim Start fest zugeteilt.

1. Verwaltung → Konsole `ready`, zurück `open v1`, dann `opened`. Kein Öffnen über den Agentenkanal.
2. MCP nutzt das bestehende synthetische stdio-Format für Initialisierung und Discovery. Einziger Aufruf: `synthetic_capabilities` ohne Argumente oder mit `{}`. Nur `v1 capabilities fixture-account` ist auf dem Agentenkanal zulässig. Keine frei wählbare Quelle, Identität, Aktion oder Nutzlast.
3. Verwaltung → Konsole `<32 zufällige Hexzeichen> v1 capabilities fixture-account`. Nur `approve ` plus dieses exakte Paket erlaubt einmalig die lokale Verfügbarkeitsprüfung. `refuse ` oder Abweichung verweigert. Kein zweiter Auftrag während der Entscheidung. Kein Secret im Ergebnis: nur `available` oder `denied`; bei Kanalverlust meldet MCP `unavailable`. Ungültige Absender, Abbruch, unaufgeforderte Konsoleneingaben oder Timeout schließen die Sitzung (30 s Entscheidung, 60 s Leerlauf). Keine Wiederholung. Der Launcher überwacht während der Entscheidung Steuerterminal und Verwaltungskanal gemeinsam, höchstens 30 s. Kanalverlust hat Vorrang vor Eingabe. Bei Ablauf oder Kanalverlust beendet der Launcher beide Kinder und wartet auf ihr Ende, auch bei offenem MCP-stdin. Ein ausstehender Aufruf kann vor EOF noch `unavailable` liefern oder ohne Antwort enden. Der PTY-Regressionstest erlaubt ab Prompt 30 s plus 3 s Nachfrist bis Prozessende und EOF.

## Nachweis und Grenzen

`cargo test --locked --offline --test local_boundary` startet unter Linux `python3 -I -B -S tests/local_boundary.py -v`. PTY-Test mit rein synthetischem Terminal, echter Prozessstart, fremde PID bei gleicher UID selbst mit weitergereichtem FD, falscher Kanal, unzulässige Operationen und Parameter, Überlänge, Manipulation, Ablehnung, Replay und Abbruch. Die vorhandenen `grants`-Tests prüfen separat die Rust-Sendepolicy; es gibt hier weder Versand noch eine Kopplung an produktive Adapter.

Annahmen: vertrauenswürdiger Kernel, Login, Terminal und unveränderliche Programmdateien; Agent ohne erhöhte Rechte, ohne Kontrolle über die Login-Sitzung oder den Launcher. Kein allgemeiner Sandbox-Nachweis gegen beliebige Programme unter derselben UID. Für produktive Trennung wären eine separate OS-Identität/Sandbox und ein realer geschützter Store gesondert zu prüfen. Die Tests ersetzen keine solche Prüfung.
