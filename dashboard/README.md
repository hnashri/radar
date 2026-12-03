# Radar Dashboard (Java)

A small desktop window that shows what Radar has found. It is written in plain Java Swing.

- It opens `../radar.db` in **read-only** mode, so it never changes Radar's data.
- It shows cards for the main numbers, today's review queue, the statuses grouped by what to do, the most targeted entities and new domains per day.
- The queue lists live domains, so it stays on your own computer: take screenshots without domain names before you share anything.

## Run it

1. Download `sqlite-jdbc-3.46.1.3.jar` from the [sqlite-jdbc releases](https://github.com/xerial/sqlite-jdbc/releases) and put it in `lib/`.
2. Open this `dashboard` folder in IntelliJ IDEA (JDK 21 or newer).
3. Choose the **Radar Dashboard** run configuration and press Run.
