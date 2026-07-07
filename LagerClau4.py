import streamlit as st
import streamlit.components.v1 as components
import sqlite3
import hashlib
import secrets
from datetime import datetime
import pandas as pd

DB_PATH = "lager.db"

MONATE = ["Januar", "Februar", "März", "April", "Mai", "Juni",
          "Juli", "August", "September", "Oktober", "November", "Dezember"]

# ---------------------------------------------------------
# Datenbank
# ---------------------------------------------------------

def get_conn():
    # Bewusst OHNE "PRAGMA foreign_keys = ON": Bewegungen (Historie) und
    # Auftragspositionen sollen als Protokoll auch dann erhalten bleiben,
    # wenn ein Artikel oder Kunde später gelöscht wird.
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    return conn


def _spalte_hinzufuegen_falls_fehlt(c, tabelle, spalte, definition):
    c.execute(f"PRAGMA table_info({tabelle})")
    spalten = [row[1] for row in c.fetchall()]
    if spalte not in spalten:
        c.execute(f"ALTER TABLE {tabelle} ADD COLUMN {spalte} {definition}")


def _hash_passwort(passwort, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", passwort.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return salt, pwd_hash


def _passwort_pruefen(passwort, salt, gespeicherter_hash):
    _, berechneter_hash = _hash_passwort(passwort, salt)
    return secrets.compare_digest(berechneter_hash, gespeicherter_hash)


def init_db():
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS artikel (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            barcode TEXT UNIQUE,
            name TEXT NOT NULL,
            kategorie TEXT,
            lagerort TEXT,
            bestand INTEGER DEFAULT 0,
            einheit TEXT DEFAULT 'Stk',
            mindestbestand INTEGER DEFAULT 0,
            preis REAL DEFAULT 0,
            notiz TEXT,
            erstellt_am TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS kunden (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            kontakt TEXT,
            adresse TEXT,
            notiz TEXT,
            erstellt_am TEXT
        )
    """)
    # Bewegungen = die unveränderliche Buchungshistorie. Enthält bewusst
    # "eingefrorene" Schnappschüsse (Name/Barcode/Lagerort/Kunde/Benutzer),
    # damit auch nach dem Löschen eines Artikels oder Kunden alles lesbar bleibt.
    c.execute("""
        CREATE TABLE IF NOT EXISTS bewegungen (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            artikel_id INTEGER,
            typ TEXT,
            menge INTEGER,
            datum TEXT,
            notiz TEXT,
            kunde_id INTEGER,
            auftrag_id INTEGER,
            benutzer TEXT,
            artikel_name TEXT,
            artikel_barcode TEXT,
            lagerort TEXT,
            kunde_name TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS auftraege (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kunde_id INTEGER NOT NULL,
            datum TEXT,
            status TEXT DEFAULT 'offen',
            notiz TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS auftrag_positionen (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            auftrag_id INTEGER NOT NULL,
            artikel_id INTEGER,
            menge INTEGER NOT NULL,
            einzelpreis REAL NOT NULL,
            datum TEXT,
            artikel_name TEXT,
            artikel_barcode TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS benutzer (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            benutzername TEXT UNIQUE NOT NULL,
            passwort_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            ist_admin INTEGER DEFAULT 0,
            erstellt_am TEXT
        )
    """)

    # Migrationen für Datenbanken aus älteren Versionen der App
    _spalte_hinzufuegen_falls_fehlt(c, "artikel", "preis", "REAL DEFAULT 0")
    _spalte_hinzufuegen_falls_fehlt(c, "bewegungen", "kunde_id", "INTEGER")
    _spalte_hinzufuegen_falls_fehlt(c, "bewegungen", "auftrag_id", "INTEGER")
    _spalte_hinzufuegen_falls_fehlt(c, "bewegungen", "benutzer", "TEXT")
    _spalte_hinzufuegen_falls_fehlt(c, "bewegungen", "artikel_name", "TEXT")
    _spalte_hinzufuegen_falls_fehlt(c, "bewegungen", "artikel_barcode", "TEXT")
    _spalte_hinzufuegen_falls_fehlt(c, "bewegungen", "lagerort", "TEXT")
    _spalte_hinzufuegen_falls_fehlt(c, "bewegungen", "kunde_name", "TEXT")
    _spalte_hinzufuegen_falls_fehlt(c, "auftrag_positionen", "artikel_name", "TEXT")
    _spalte_hinzufuegen_falls_fehlt(c, "auftrag_positionen", "artikel_barcode", "TEXT")

    # Erstes Admin-Konto anlegen, falls noch keine Benutzer existieren
    c.execute("SELECT COUNT(*) FROM benutzer")
    if c.fetchone()[0] == 0:
        salt, pwd_hash = _hash_passwort("Admin1234")
        c.execute("""
            INSERT INTO benutzer (benutzername, passwort_hash, salt, ist_admin, erstellt_am)
            VALUES (?, ?, ?, 1, ?)
        """, ("admin", pwd_hash, salt, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

    conn.commit()
    conn.close()


# --------------------- Benutzer / Login ---------------------

def benutzer_login(benutzername, passwort):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT passwort_hash, salt, ist_admin FROM benutzer WHERE benutzername = ?", (benutzername,))
    row = c.fetchone()
    conn.close()
    if row is None:
        return None
    pwd_hash, salt, ist_admin = row
    if _passwort_pruefen(passwort, salt, pwd_hash):
        return {"benutzername": benutzername, "ist_admin": bool(ist_admin)}
    return None


def benutzer_anlegen(benutzername, passwort, ist_admin=False):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT id FROM benutzer WHERE benutzername = ?", (benutzername,))
    if c.fetchone() is not None:
        conn.close()
        return False, "Dieser Benutzername ist bereits vergeben."
    salt, pwd_hash = _hash_passwort(passwort)
    c.execute("""
        INSERT INTO benutzer (benutzername, passwort_hash, salt, ist_admin, erstellt_am)
        VALUES (?, ?, ?, ?, ?)
    """, (benutzername, pwd_hash, salt, 1 if ist_admin else 0, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()
    return True, f"Benutzer '{benutzername}' wurde angelegt."


def get_all_benutzer():
    conn = get_conn()
    df = pd.read_sql_query("SELECT id, benutzername, ist_admin, erstellt_am FROM benutzer ORDER BY benutzername", conn)
    conn.close()
    return df


def anzahl_admins():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM benutzer WHERE ist_admin = 1")
    n = c.fetchone()[0]
    conn.close()
    return n


def benutzer_loeschen(benutzer_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM benutzer WHERE id = ?", (benutzer_id,))
    conn.commit()
    conn.close()


# --------------------- Schnappschuss-Hilfsfunktionen ---------------------

def _artikel_snapshot(c, artikel_id):
    c.execute("SELECT name, barcode, lagerort FROM artikel WHERE id = ?", (artikel_id,))
    row = c.fetchone()
    return row if row else (None, None, None)


def _kunde_snapshot(c, kunde_id):
    if not kunde_id:
        return None
    c.execute("SELECT name FROM kunden WHERE id = ?", (kunde_id,))
    row = c.fetchone()
    return row[0] if row else None


# --------------------- Artikel ---------------------

def get_artikel_by_barcode(barcode):
    conn = get_conn()
    df = pd.read_sql_query("SELECT * FROM artikel WHERE barcode = ?", conn, params=(barcode,))
    conn.close()
    return df.iloc[0] if not df.empty else None


def get_all_artikel():
    conn = get_conn()
    df = pd.read_sql_query("SELECT * FROM artikel ORDER BY name", conn)
    conn.close()
    return df


def add_artikel(barcode, name, kategorie, lagerort, bestand, einheit, mindestbestand, preis, notiz):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        INSERT INTO artikel (barcode, name, kategorie, lagerort, bestand, einheit, mindestbestand, preis, notiz, erstellt_am)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (barcode or None, name, kategorie, lagerort, bestand, einheit, mindestbestand, preis, notiz,
          datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()


def delete_artikel(artikel_id):
    # Es werden bewusst KEINE Bewegungen oder Auftragspositionen gelöscht:
    # Diese behalten ihren eingefrorenen Schnappschuss und bleiben in der
    # Historie und in Aufträgen weiterhin vollständig einsehbar.
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM artikel WHERE id = ?", (artikel_id,))
    conn.commit()
    conn.close()


# --------------------- Buchungen / Historie ---------------------

def buchen(artikel_id, typ, menge, notiz="", kunde_id=None, auftrag_id=None, benutzer=None):
    conn = get_conn()
    c = conn.cursor()
    artikel_name, artikel_barcode, lagerort = _artikel_snapshot(c, artikel_id)
    kunde_name = _kunde_snapshot(c, kunde_id)
    delta = menge if typ == "Zubuchung" else -menge
    c.execute("UPDATE artikel SET bestand = bestand + ? WHERE id = ?", (delta, artikel_id))
    c.execute("""
        INSERT INTO bewegungen (artikel_id, typ, menge, datum, notiz, kunde_id, auftrag_id,
                                 benutzer, artikel_name, artikel_barcode, lagerort, kunde_name)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (artikel_id, typ, menge, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), notiz, kunde_id, auftrag_id,
          benutzer, artikel_name, artikel_barcode, lagerort, kunde_name))
    conn.commit()
    conn.close()


def get_historie(artikel_id=None, kunde_id=None, typ=None, limit=2000):
    conn = get_conn()
    basis = """
        SELECT b.id, b.datum, b.typ, b.menge, b.notiz, b.benutzer, b.kunde_id,
               COALESCE(b.artikel_name, a.name, '(gelöschter Artikel)') AS artikel,
               COALESCE(b.artikel_barcode, a.barcode, '–') AS barcode,
               COALESCE(b.lagerort, a.lagerort, '–') AS lagerort,
               CASE WHEN b.kunde_id IS NULL THEN NULL
                    ELSE COALESCE(b.kunde_name, k.name, '(gelöschter Kunde)') END AS kunde
        FROM bewegungen b
        LEFT JOIN artikel a ON a.id = b.artikel_id
        LEFT JOIN kunden k ON k.id = b.kunde_id
    """
    where, params = [], []
    if artikel_id:
        where.append("b.artikel_id = ?"); params.append(artikel_id)
    if kunde_id:
        where.append("b.kunde_id = ?"); params.append(kunde_id)
    if typ:
        where.append("b.typ = ?"); params.append(typ)
    if where:
        basis += " WHERE " + " AND ".join(where)
    basis += " ORDER BY b.id DESC LIMIT ?"
    params.append(limit)
    df = pd.read_sql_query(basis, conn, params=params)
    conn.close()
    df["benutzer"] = df["benutzer"].fillna("–")
    return df


# --------------------- Kunden ---------------------

def add_kunde(name, kontakt, adresse, notiz):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        INSERT INTO kunden (name, kontakt, adresse, notiz, erstellt_am)
        VALUES (?, ?, ?, ?, ?)
    """, (name, kontakt, adresse, notiz, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()


def get_all_kunden():
    conn = get_conn()
    df = pd.read_sql_query("SELECT * FROM kunden ORDER BY name", conn)
    conn.close()
    return df


def delete_kunde(kunde_id, benutzer=None):
    # Offene wie geschlossene Aufträge dieses Kunden werden zurückgebucht
    # (Bestand wiederhergestellt); die daraus entstehenden Bewegungen
    # bleiben mit Namens-Schnappschuss dauerhaft in der Historie erhalten.
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT id FROM auftraege WHERE kunde_id = ?", (kunde_id,))
    auftrag_ids = [row[0] for row in c.fetchall()]
    conn.close()
    for aid in auftrag_ids:
        delete_auftrag(aid, benutzer=benutzer)
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM kunden WHERE id = ?", (kunde_id,))
    conn.commit()
    conn.close()


# --------------------- Kundenaufträge ---------------------

def create_auftrag(kunde_id, notiz=""):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        INSERT INTO auftraege (kunde_id, datum, status, notiz)
        VALUES (?, ?, 'offen', ?)
    """, (kunde_id, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), notiz))
    conn.commit()
    neue_id = c.lastrowid
    conn.close()
    return neue_id


def get_auftraege(kunde_id=None):
    conn = get_conn()
    basis = """
        SELECT a.id, a.kunde_id, k.name AS kunde, a.datum, a.status, a.notiz,
               COALESCE(SUM(p.menge * p.einzelpreis), 0) AS summe
        FROM auftraege a
        JOIN kunden k ON k.id = a.kunde_id
        LEFT JOIN auftrag_positionen p ON p.auftrag_id = a.id
    """
    params = []
    if kunde_id:
        basis += " WHERE a.kunde_id = ?"
        params.append(kunde_id)
    basis += " GROUP BY a.id ORDER BY a.id DESC"
    df = pd.read_sql_query(basis, conn, params=params)
    conn.close()
    return df


def get_auftrag(auftrag_id):
    conn = get_conn()
    df = pd.read_sql_query("""
        SELECT a.id, a.kunde_id, k.name AS kunde, a.datum, a.status, a.notiz
        FROM auftraege a JOIN kunden k ON k.id = a.kunde_id
        WHERE a.id = ?
    """, conn, params=(auftrag_id,))
    conn.close()
    return df.iloc[0] if not df.empty else None


def get_auftrag_positionen(auftrag_id):
    conn = get_conn()
    df = pd.read_sql_query("""
        SELECT p.id, p.artikel_id,
               COALESCE(p.artikel_name, a.name, '(gelöschter Artikel)') AS artikel,
               COALESCE(p.artikel_barcode, a.barcode, '–') AS barcode,
               p.menge, p.einzelpreis, (p.menge * p.einzelpreis) AS summe, p.datum
        FROM auftrag_positionen p
        LEFT JOIN artikel a ON a.id = p.artikel_id
        WHERE p.auftrag_id = ?
        ORDER BY p.id
    """, conn, params=(auftrag_id,))
    conn.close()
    return df


def add_auftrag_position(auftrag_id, kunde_id, artikel_id, menge, einzelpreis, benutzer=None):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT bestand, einheit, name, barcode, lagerort FROM artikel WHERE id = ?", (artikel_id,))
    row = c.fetchone()
    if row is None:
        conn.close()
        return False, "Artikel nicht gefunden."
    bestand, einheit, artikel_name, artikel_barcode, lagerort = row
    if menge > bestand:
        conn.close()
        return False, f"Nicht genug Bestand (nur {bestand} {einheit} verfügbar)."
    kunde_name = _kunde_snapshot(c, kunde_id)
    datum = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("""
        INSERT INTO auftrag_positionen (auftrag_id, artikel_id, menge, einzelpreis, datum, artikel_name, artikel_barcode)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (auftrag_id, artikel_id, menge, einzelpreis, datum, artikel_name, artikel_barcode))
    c.execute("UPDATE artikel SET bestand = bestand - ? WHERE id = ?", (menge, artikel_id))
    c.execute("""
        INSERT INTO bewegungen (artikel_id, typ, menge, datum, notiz, kunde_id, auftrag_id,
                                 benutzer, artikel_name, artikel_barcode, lagerort, kunde_name)
        VALUES (?, 'Abbuchung', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (artikel_id, menge, datum, f"Auftrag #{auftrag_id}", kunde_id, auftrag_id,
          benutzer, artikel_name, artikel_barcode, lagerort, kunde_name))
    conn.commit()
    conn.close()
    return True, "Position hinzugefügt und abgebucht."


def remove_auftrag_position(position_id, benutzer=None):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT auftrag_id, artikel_id, menge FROM auftrag_positionen WHERE id = ?", (position_id,))
    row = c.fetchone()
    if row is None:
        conn.close()
        return
    auftrag_id, artikel_id, menge = row
    c.execute("SELECT kunde_id FROM auftraege WHERE id = ?", (auftrag_id,))
    kunde_row = c.fetchone()
    kunde_id = kunde_row[0] if kunde_row else None
    artikel_name, artikel_barcode, lagerort = _artikel_snapshot(c, artikel_id)
    kunde_name = _kunde_snapshot(c, kunde_id)
    c.execute("UPDATE artikel SET bestand = bestand + ? WHERE id = ?", (menge, artikel_id))
    datum = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("""
        INSERT INTO bewegungen (artikel_id, typ, menge, datum, notiz, kunde_id, auftrag_id,
                                 benutzer, artikel_name, artikel_barcode, lagerort, kunde_name)
        VALUES (?, 'Zubuchung', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (artikel_id, menge, datum, f"Rückbuchung: Position aus Auftrag #{auftrag_id} entfernt", kunde_id, auftrag_id,
          benutzer, artikel_name, artikel_barcode, lagerort, kunde_name))
    c.execute("DELETE FROM auftrag_positionen WHERE id = ?", (position_id,))
    conn.commit()
    conn.close()


def update_position_preis(position_id, neuer_preis):
    conn = get_conn()
    c = conn.cursor()
    c.execute("UPDATE auftrag_positionen SET einzelpreis = ? WHERE id = ?", (neuer_preis, position_id))
    conn.commit()
    conn.close()


def update_auftrag_status(auftrag_id, status):
    conn = get_conn()
    c = conn.cursor()
    c.execute("UPDATE auftraege SET status = ? WHERE id = ?", (status, auftrag_id))
    conn.commit()
    conn.close()


def delete_auftrag(auftrag_id, benutzer=None):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT artikel_id, menge FROM auftrag_positionen WHERE auftrag_id = ?", (auftrag_id,))
    positionen = c.fetchall()
    c.execute("SELECT kunde_id FROM auftraege WHERE id = ?", (auftrag_id,))
    kunde_row = c.fetchone()
    kunde_id = kunde_row[0] if kunde_row else None
    kunde_name = _kunde_snapshot(c, kunde_id)
    datum = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for artikel_id, menge in positionen:
        artikel_name, artikel_barcode, lagerort = _artikel_snapshot(c, artikel_id)
        c.execute("UPDATE artikel SET bestand = bestand + ? WHERE id = ?", (menge, artikel_id))
        c.execute("""
            INSERT INTO bewegungen (artikel_id, typ, menge, datum, notiz, kunde_id, auftrag_id,
                                     benutzer, artikel_name, artikel_barcode, lagerort, kunde_name)
            VALUES (?, 'Zubuchung', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (artikel_id, menge, datum, f"Rückbuchung: Auftrag #{auftrag_id} gelöscht", kunde_id, auftrag_id,
              benutzer, artikel_name, artikel_barcode, lagerort, kunde_name))
    c.execute("DELETE FROM auftrag_positionen WHERE auftrag_id = ?", (auftrag_id,))
    c.execute("DELETE FROM auftraege WHERE id = ?", (auftrag_id,))
    conn.commit()
    conn.close()


# ---------------------------------------------------------
# Hilfsfunktionen: Zeitraum-Filter & Tabellen-Markierung
# ---------------------------------------------------------

def zeitraum_jahre(df):
    if df.empty:
        return []
    dt = pd.to_datetime(df["datum"])
    return [str(j) for j in sorted(dt.dt.year.unique(), reverse=True)]


def filter_zeitraum(df, jahr_wahl, monat_wahl):
    if df.empty:
        return df
    df = df.copy()
    dt = pd.to_datetime(df["datum"])
    if jahr_wahl != "Alle":
        maske = dt.dt.year == int(jahr_wahl)
        df, dt = df[maske], dt[maske]
    if monat_wahl != "Alle":
        monat_num = MONATE.index(monat_wahl) + 1
        df = df[dt.dt.month == monat_num]
    return df


def markiere_mindestbestand(df_anzeige, bestand_col="Bestand", mindest_col="Mindestbestand", preis_col=None):
    styler = df_anzeige.style

    def hl(row):
        try:
            if row[bestand_col] <= row[mindest_col]:
                return ["background-color: #ffd6d6"] * len(row)
        except Exception:
            pass
        return [""] * len(row)

    styler = styler.apply(hl, axis=1)
    if preis_col and preis_col in df_anzeige.columns:
        styler = styler.format({preis_col: "{:.2f} €"})
    styler = styler.hide(axis="index")
    return styler


# ---------------------------------------------------------
# Hilfsfunktionen: Kunden- & Artikel-Suche
# ---------------------------------------------------------

def kunde_suche_auswahl(df_kunden, key_prefix, label="Kunde", zusatz_optionen=None):
    """Suchfeld + gefilterte Auswahl für Kunden.
    zusatz_optionen (z. B. ["Alle"]) werden der Liste vorangestellt.
    Gibt (kunde_id, angezeigter_name) zurück; kunde_id ist None, wenn eine
    Zusatzoption gewählt wurde oder keine Kunden vorhanden/gefunden sind."""
    if df_kunden.empty:
        st.info("Keine Kunden vorhanden.")
        return None, None

    suche = st.text_input(f"🔍 {label} suchen", key=f"{key_prefix}_suche", placeholder="Namen eingeben...")
    gefiltert = df_kunden
    if suche:
        s = suche.lower()
        gefiltert = df_kunden[df_kunden.apply(
            lambda r: s in str(r["name"]).lower() or s in str(r["kontakt"]).lower(), axis=1
        )]

    if gefiltert.empty:
        st.warning("Keine Kunden gefunden.")
        return None, None

    optionen = gefiltert.apply(lambda r: f"{r['id']} – {r['name']}", axis=1).tolist()
    if zusatz_optionen:
        optionen = list(zusatz_optionen) + optionen

    wahl = st.selectbox(label, optionen, key=f"{key_prefix}_select")
    if zusatz_optionen and wahl in zusatz_optionen:
        return None, wahl
    kid = int(wahl.split(" – ")[0])
    kname = wahl.split(" – ", 1)[1]
    return kid, kname


def artikel_suche_auswahl(df_artikel, key_prefix, label="Artikel"):
    """Suchfeld + gefilterte Auswahl für Artikel (Name, Barcode, Kategorie).
    Gibt die Artikel-ID zurück oder None."""
    if df_artikel.empty:
        st.info("Keine Artikel vorhanden.")
        return None

    suche = st.text_input(f"🔍 {label} suchen (Name, Barcode, Kategorie)", key=f"{key_prefix}_suche", placeholder="Suchbegriff eingeben...")
    gefiltert = df_artikel
    if suche:
        s = suche.lower()
        gefiltert = df_artikel[df_artikel.apply(
            lambda r: s in str(r["name"]).lower() or s in str(r["barcode"]).lower() or s in str(r["kategorie"]).lower(),
            axis=1
        )]

    if gefiltert.empty:
        st.warning("Keine Artikel gefunden.")
        return None

    optionen = gefiltert.apply(lambda r: f"{r['id']} – {r['name']} ({r['barcode'] or '–'})", axis=1).tolist()
    wahl = st.selectbox(label, optionen, key=f"{key_prefix}_select")
    return int(wahl.split(" – ")[0])


# ---------------------------------------------------------
# App-Grundgerüst
# ---------------------------------------------------------

st.set_page_config(page_title="Lagerverwaltung", page_icon="📦", layout="wide")
init_db()

if "seite" not in st.session_state:
    st.session_state["seite"] = "Hauptseite"
if "eingeloggt" not in st.session_state:
    st.session_state["eingeloggt"] = False
if "benutzer_name" not in st.session_state:
    st.session_state["benutzer_name"] = None
if "benutzer_ist_admin" not in st.session_state:
    st.session_state["benutzer_ist_admin"] = False


def goto(ziel):
    st.session_state["seite"] = ziel


# --------------------- Login-Bildschirm ---------------------
if not st.session_state["eingeloggt"]:
    st.markdown("""
        <div style="max-width:420px; margin: 70px auto 10px auto; text-align:center;">
            <div style="font-size:52px;">📦</div>
            <h2 style="margin-top:0; margin-bottom:4px;">Lagerverwaltung</h2>
            <p style="color:#6c6f76;">Bitte melde dich an, um fortzufahren.</p>
        </div>
    """, unsafe_allow_html=True)

    _, mitte, _ = st.columns([1, 1.2, 1])
    with mitte:
        with st.form("login_form"):
            benutzername_eingabe = st.text_input("Benutzername")
            passwort_eingabe = st.text_input("Passwort", type="password")
            login_submit = st.form_submit_button("Anmelden", type="primary", use_container_width=True)

        if login_submit:
            if not benutzername_eingabe or not passwort_eingabe:
                st.error("Bitte Benutzername und Passwort eingeben.")
            else:
                ergebnis = benutzer_login(benutzername_eingabe.strip(), passwort_eingabe)
                if ergebnis is None:
                    st.error("Benutzername oder Passwort ist falsch.")
                else:
                    st.session_state["eingeloggt"] = True
                    st.session_state["benutzer_name"] = ergebnis["benutzername"]
                    st.session_state["benutzer_ist_admin"] = ergebnis["ist_admin"]
                    st.session_state["seite"] = "Hauptseite"
                    st.rerun()

    st.stop()


# --------------------- Navigation (nur nach Login) ---------------------
NAV_ITEMS = [
    ("Bestände", "📊", "Alle Artikel, Mengen und Preise einsehen, filtern und suchen"),
    ("Artikel anlegen", "➕", "Neuen Artikel erfassen – auch per Barcode-Scanner"),
    ("Wareneingang", "📥", "Ware zubuchen (Bestand erhöhen)"),
    ("Warenausgang", "📤", "Ware für einen Kundenauftrag abbuchen"),
    ("Kunden", "👤", "Kunden anlegen und deren erhaltene Ware einsehen"),
    ("Aufträge", "🧾", "Alle Kundenaufträge einsehen, filtern und verwalten"),
    ("Lagerorte", "📍", "Bestände nach Lagerort anzeigen"),
    ("Historie", "📜", "Alle Buchungen – nach Typ, Monat, Jahr & Benutzer"),
]
if st.session_state["benutzer_ist_admin"]:
    NAV_ITEMS = NAV_ITEMS + [("Benutzerverwaltung", "🔐", "Benutzerkonten anlegen und verwalten (nur Admin)")]

# --------------------- Sidebar-Navigation ---------------------
with st.sidebar:
    st.title("📦 Lagerverwaltung")
    st.caption(
        f"👋 Angemeldet als **{st.session_state['benutzer_name']}**"
        + (" · Admin" if st.session_state["benutzer_ist_admin"] else "")
    )
    if st.button("🚪 Abmelden", use_container_width=True, key="logout_btn"):
        st.session_state["eingeloggt"] = False
        st.session_state["benutzer_name"] = None
        st.session_state["benutzer_ist_admin"] = False
        st.session_state["seite"] = "Hauptseite"
        st.rerun()

    st.divider()

    if st.button(
        "🏠 Hauptseite", use_container_width=True, key="nav_home",
        type="primary" if st.session_state["seite"] == "Hauptseite" else "secondary"
    ):
        goto("Hauptseite")
        st.rerun()

    st.divider()

    for label, icon, _ in NAV_ITEMS:
        if st.button(
            f"{icon} {label}", use_container_width=True, key=f"nav_{label}",
            type="primary" if st.session_state["seite"] == label else "secondary"
        ):
            goto(label)
            st.rerun()

seite = st.session_state["seite"]

# --------------------- Zurück-zur-Hauptseite-Schaltfläche ---------------------
if seite != "Hauptseite":
    if st.button("🏠 Zurück zur Hauptseite", key="back_home"):
        goto("Hauptseite")
        st.rerun()
    st.divider()


# ===========================================================
# HAUPTSEITE
# ===========================================================
if seite == "Hauptseite":

    components.html("""
        <div style="
            background: linear-gradient(135deg, #ff4b4b 0%, #ff8a5b 100%);
            border-radius: 16px;
            padding: 22px 32px;
            color: white;
            font-family: 'Source Sans Pro', Arial, sans-serif;
            display: flex;
            justify-content: space-between;
            align-items: center;
            box-shadow: 0 4px 14px rgba(0,0,0,0.18);
        ">
            <div>
                <div style="font-size:14px; opacity:0.9; letter-spacing:1.5px; text-transform:uppercase;">Heute ist</div>
                <div id="dateOut" style="font-size:26px; font-weight:700; margin-top:2px;"></div>
            </div>
            <div style="text-align:right;">
                <div style="font-size:14px; opacity:0.9; letter-spacing:1.5px; text-transform:uppercase;">Uhrzeit</div>
                <div id="timeOut" style="font-size:42px; font-weight:800; font-variant-numeric: tabular-nums;"></div>
            </div>
        </div>
        <script>
            function tick() {
                const now = new Date();
                document.getElementById('dateOut').innerText =
                    now.toLocaleDateString('de-DE', { weekday: 'long', day: '2-digit', month: 'long', year: 'numeric' });
                document.getElementById('timeOut').innerText =
                    now.toLocaleTimeString('de-DE');
            }
            tick();
            setInterval(tick, 1000);
        </script>
        <style> html, body { margin: 0; background: transparent; } </style>
    """, height=110)

    st.write("")
    st.title("📦 Lagerverwaltung")
    st.caption("Wähle eine Funktion, um loszulegen.")

    df_art = get_all_artikel()
    df_kun = get_all_kunden()
    kritisch = df_art[df_art["bestand"] <= df_art["mindestbestand"]] if not df_art.empty else df_art

    m1, m2, m3 = st.columns(3)
    m1.metric("📦 Artikel im Bestand", len(df_art))
    m2.metric("👤 Kunden", len(df_kun))
    m3.metric("⚠️ Unter Mindestbestand", len(kritisch))

    st.write("")
    st.write("")

    for start in range(0, len(NAV_ITEMS), 3):
        cols = st.columns(3)
        for col, (label, icon, beschreibung) in zip(cols, NAV_ITEMS[start:start + 3]):
            with col:
                with st.container(border=True):
                    st.markdown(f"### {icon} {label}")
                    st.caption(beschreibung)
                    if st.button("Öffnen", key=f"open_{label}", use_container_width=True, type="primary"):
                        goto(label)
                        st.rerun()

# ===========================================================
# BESTÄNDE
# ===========================================================
elif seite == "Bestände":
    st.title("📊 Bestände")
    df = get_all_artikel()

    if df.empty:
        st.info("Noch keine Artikel angelegt. Wechsle zu 'Artikel anlegen'.")
    else:
        col1, col2, col3 = st.columns([2, 1, 1])
        suche = col1.text_input("🔍 Suche (Name, Barcode, Kategorie, Lagerort)")
        nur_kritisch = col2.checkbox("Nur unter Mindestbestand")
        lagerorte = ["Alle"] + sorted([x for x in df["lagerort"].dropna().unique()])
        lagerort_filter = col3.selectbox("Lagerort", lagerorte)

        gefiltert = df.copy()
        if suche:
            s = suche.lower()
            gefiltert = gefiltert[
                gefiltert.apply(lambda r: s in str(r["name"]).lower()
                                 or s in str(r["barcode"]).lower()
                                 or s in str(r["kategorie"]).lower()
                                 or s in str(r["lagerort"]).lower(), axis=1)
            ]
        if lagerort_filter != "Alle":
            gefiltert = gefiltert[gefiltert["lagerort"] == lagerort_filter]
        if nur_kritisch:
            gefiltert = gefiltert[gefiltert["bestand"] <= gefiltert["mindestbestand"]]

        anzeige = gefiltert[["barcode", "name", "kategorie", "lagerort", "bestand", "einheit", "mindestbestand", "preis"]].rename(
            columns={
                "barcode": "Barcode", "name": "Name", "kategorie": "Kategorie",
                "lagerort": "Lagerort", "bestand": "Bestand", "einheit": "Einheit",
                "mindestbestand": "Mindestbestand", "preis": "Preis (€)"
            }
        )
        st.dataframe(markiere_mindestbestand(anzeige, preis_col="Preis (€)"), use_container_width=True)
        st.caption(f"🔴 rot markiert = Bestand ist auf oder unter dem Mindestbestand · {len(gefiltert)} von {len(df)} Artikeln angezeigt")

        with st.expander("🗑️ Artikel löschen"):
            st.caption("Bereits erfasste Buchungen zu diesem Artikel bleiben unverändert in der Historie erhalten.")
            aid_loeschen = artikel_suche_auswahl(df, key_prefix="bestaende_loeschen", label="Artikel zum Löschen")
            if aid_loeschen is not None:
                if st.button("Artikel endgültig löschen", type="secondary", key="artikel_loeschen_btn"):
                    delete_artikel(aid_loeschen)
                    st.success("Artikel gelöscht.")
                    st.rerun()

# ===========================================================
# ARTIKEL ANLEGEN
# ===========================================================
elif seite == "Artikel anlegen":
    st.title("➕ Neuen Artikel anlegen")
    st.caption("Barcode-Feld einfach mit dem Handscanner scannen – Cursor hineinklicken, scannen, Enter kommt automatisch vom Scanner.")

    with st.form("neuer_artikel", clear_on_submit=True):
        c1, c2 = st.columns(2)
        barcode = c1.text_input("Barcode / Artikelnummer", placeholder="Hier scannen oder manuell eingeben")
        name = c2.text_input("Bezeichnung *")

        c3, c4 = st.columns(2)
        kategorie = c3.text_input("Kategorie", placeholder="z. B. Schrauben, Elektronik, ...")
        lagerort = c4.text_input("Lagerort", placeholder="z. B. Regal 3 / Fach B")

        c5, c6, c7, c8 = st.columns(4)
        bestand = c5.number_input("Anfangsbestand", min_value=0, value=0, step=1)
        einheit = c6.text_input("Einheit", value="Stk")
        mindestbestand = c7.number_input("Mindestbestand", min_value=0, value=0, step=1)
        preis = c8.number_input("Verkaufspreis (€)", min_value=0.0, value=0.0, step=0.5, format="%.2f")

        notiz = st.text_area("Notiz (optional)")

        submitted = st.form_submit_button("Artikel anlegen", type="primary")
        if submitted:
            if not name:
                st.error("Bitte eine Bezeichnung eingeben.")
            elif barcode and get_artikel_by_barcode(barcode) is not None:
                st.error("Ein Artikel mit diesem Barcode existiert bereits.")
            else:
                add_artikel(barcode, name, kategorie, lagerort, bestand, einheit, mindestbestand, preis, notiz)
                st.success(f"Artikel '{name}' wurde angelegt.")

# ===========================================================
# WARENEINGANG (Zubuchen)
# ===========================================================
elif seite == "Wareneingang":
    st.title("📥 Wareneingang – Ware zubuchen")
    st.caption("Barcode scannen oder eintippen und Enter drücken.")

    if "artikel_eingang" not in st.session_state:
        st.session_state["artikel_eingang"] = None

    with st.form("scan_form_eingang"):
        scan_barcode = st.text_input("Barcode scannen", key="scan_input_eingang")
        scan_submit = st.form_submit_button("Suchen")

    if scan_submit and scan_barcode:
        artikel = get_artikel_by_barcode(scan_barcode)
        if artikel is None:
            st.error("Kein Artikel mit diesem Barcode gefunden. Ggf. unten suchen.")
            st.session_state["artikel_eingang"] = None
        else:
            st.session_state["artikel_eingang"] = artikel

    with st.expander("Alternativ: Artikel suchen"):
        df_all = get_all_artikel()
        aid_gewaehlt = artikel_suche_auswahl(df_all, key_prefix="eingang_suche", label="Artikel")
        if aid_gewaehlt is not None and st.button("Diesen Artikel wählen", key="manual_btn_eingang"):
            st.session_state["artikel_eingang"] = df_all[df_all["id"] == aid_gewaehlt].iloc[0]

    artikel = st.session_state["artikel_eingang"]
    if artikel is not None:
        st.divider()
        st.subheader(f"📦 {artikel['name']}")
        c1, c2, c3 = st.columns(3)
        c1.metric("Aktueller Bestand", f"{artikel['bestand']} {artikel['einheit']}")
        c2.write(f"**Lagerort:** {artikel['lagerort'] or '–'}")
        c3.write(f"**Barcode:** {artikel['barcode'] or '–'}")

        menge = st.number_input("Menge", min_value=1, value=1, step=1, key="menge_eingang")
        notiz_buchung = st.text_input("Notiz zur Buchung (optional)", key="notiz_eingang")

        if st.button("➕ Zubuchen (Wareneingang)", type="primary", use_container_width=True):
            buchen(int(artikel["id"]), "Zubuchung", int(menge), notiz_buchung, benutzer=st.session_state["benutzer_name"])
            st.success(f"{menge} {artikel['einheit']} zugebucht.")
            st.session_state["artikel_eingang"] = None
            st.rerun()

    st.divider()
    st.subheader("Letzte Wareneingänge")
    hist = get_historie(typ="Zubuchung", limit=500)
    if hist.empty:
        st.info("Noch keine Wareneingänge erfasst.")
    else:
        fc1, fc2 = st.columns(2)
        jahr_wahl = fc1.selectbox("Jahr", ["Alle"] + zeitraum_jahre(hist), key="eingang_jahr")
        monat_wahl = fc2.selectbox("Monat", ["Alle"] + MONATE, key="eingang_monat")
        hist_gefiltert = filter_zeitraum(hist, jahr_wahl, monat_wahl)
        st.dataframe(
            hist_gefiltert[["datum", "artikel", "barcode", "menge", "benutzer", "notiz"]].rename(columns={
                "datum": "Datum", "artikel": "Artikel", "barcode": "Barcode",
                "menge": "Menge", "benutzer": "Benutzer", "notiz": "Notiz"
            }),
            use_container_width=True, hide_index=True
        )

# ===========================================================
# WARENAUSGANG (Abbuchen – ausschließlich über einen Kundenauftrag)
# ===========================================================
elif seite == "Warenausgang":
    st.title("📤 Warenausgang – Ware abbuchen")
    st.caption("Ware wird immer einem Kundenauftrag zugeordnet. Zuerst Kunde suchen, dann einen Auftrag erstellen oder einen offenen Auftrag fortsetzen.")

    if "ausgang_auftrag_id" not in st.session_state:
        st.session_state["ausgang_auftrag_id"] = None

    # --------- Schritt 1: Kein aktiver Auftrag -> Kunde suchen + Auftrag wählen/erstellen ---------
    if st.session_state["ausgang_auftrag_id"] is None:
        df_kunden = get_all_kunden()
        if df_kunden.empty:
            st.warning("Noch keine Kunden angelegt. Bitte zuerst unter 'Kunden' einen Kunden anlegen.")
        else:
            st.subheader("1. Kunde suchen")
            kid, kname = kunde_suche_auswahl(df_kunden, key_prefix="ausgang_kunde")

            if kid is not None:
                st.divider()
                st.subheader("2. Auftrag erstellen oder fortsetzen")

                offene = get_auftraege(kunde_id=kid)
                offene = offene[offene["status"] == "offen"] if not offene.empty else offene

                oc1, oc2 = st.columns(2)
                with oc1:
                    st.markdown(f"**Neuer Auftrag für {kname}**")
                    if st.button("➕ Neuen Auftrag erstellen", type="primary", key="ausgang_neuer_auftrag"):
                        neue_id = create_auftrag(kid)
                        st.session_state["ausgang_auftrag_id"] = neue_id
                        st.rerun()
                with oc2:
                    st.markdown("**Offenen Auftrag fortsetzen**")
                    if offene.empty:
                        st.caption("Keine offenen Aufträge für diesen Kunden.")
                    else:
                        auswahl = st.selectbox(
                            "Offener Auftrag",
                            offene.apply(lambda r: f"{r['id']} – {r['datum']} – Summe bisher: {r['summe']:.2f} €", axis=1),
                            key="ausgang_auftrag_wahl"
                        )
                        if st.button("Auftrag öffnen", key="ausgang_auftrag_oeffnen"):
                            st.session_state["ausgang_auftrag_id"] = int(auswahl.split(" – ")[0])
                            st.rerun()

    # --------- Schritt 2: Aktiver Auftrag -> Artikel abbuchen ---------
    else:
        auftrag = get_auftrag(st.session_state["ausgang_auftrag_id"])
        if auftrag is None or auftrag["status"] != "offen":
            st.session_state["ausgang_auftrag_id"] = None
            st.rerun()
        else:
            aid = int(auftrag["id"])
            kid = int(auftrag["kunde_id"])

            st.success(f"Aktiver Auftrag: **#{aid}** für **{auftrag['kunde']}**")
            if st.button("↩️ Anderen Kunden / Auftrag wählen", key="ausgang_wechseln"):
                st.session_state["ausgang_auftrag_id"] = None
                st.rerun()

            st.divider()
            st.subheader("Artikel abbuchen")

            with st.form("scan_form_ausgang", clear_on_submit=True):
                scan_barcode = st.text_input("Barcode scannen", key="scan_input_ausgang")
                scan_submit = st.form_submit_button("Suchen")

            gescannter_artikel = None
            if scan_submit and scan_barcode:
                gescannter_artikel = get_artikel_by_barcode(scan_barcode)
                if gescannter_artikel is None:
                    st.error("Kein Artikel mit diesem Barcode gefunden. Ggf. unten suchen.")

            st.markdown("**Oder Artikel suchen:**")
            df_art = get_all_artikel()
            art_id_suche = artikel_suche_auswahl(df_art, key_prefix="ausgang_suche", label="Artikel")

            ziel_artikel_id = None
            if gescannter_artikel is not None:
                ziel_artikel_id = int(gescannter_artikel["id"])
            elif art_id_suche is not None:
                ziel_artikel_id = art_id_suche

            if ziel_artikel_id is not None and not df_art.empty:
                art_row = df_art[df_art["id"] == ziel_artikel_id]
                if not art_row.empty:
                    art_row = art_row.iloc[0]
                    st.write(f"**{art_row['name']}** · Bestand: {art_row['bestand']} {art_row['einheit']} · Lagerort: {art_row['lagerort'] or '–'}")

                    mc1, mc2 = st.columns(2)
                    menge = mc1.number_input("Menge", min_value=1, value=1, step=1, key="ausgang_menge")
                    preis = mc2.number_input(
                        "Preis/Stk (€)", min_value=0.0, value=float(art_row["preis"] or 0), step=0.5,
                        format="%.2f", key="ausgang_preis"
                    )

                    if st.button("➖ Abbuchen & zum Auftrag hinzufügen", type="primary", use_container_width=True):
                        ok, msg = add_auftrag_position(
                            aid, kid, ziel_artikel_id, int(menge), float(preis),
                            benutzer=st.session_state["benutzer_name"]
                        )
                        if ok:
                            st.success(msg)
                            st.rerun()
                        else:
                            st.error(msg)

            st.divider()
            st.subheader("Positionen in diesem Auftrag")
            pos = get_auftrag_positionen(aid)
            if pos.empty:
                st.info("Noch keine Artikel in diesem Auftrag abgebucht.")
            else:
                st.dataframe(
                    pos[["artikel", "barcode", "menge", "einzelpreis", "summe"]].rename(columns={
                        "artikel": "Artikel", "barcode": "Barcode", "menge": "Menge",
                        "einzelpreis": "Einzelpreis (€)", "summe": "Summe (€)"
                    }),
                    use_container_width=True, hide_index=True
                )
                st.markdown(f"### Summe bisher: {float(pos['summe'].sum()):.2f} €")

            st.caption("Preise ändern, Positionen entfernen, Status setzen oder den Auftrag löschen: siehe Seite 'Aufträge'.")

    st.divider()
    st.subheader("Letzte Warenausgänge")
    hist = get_historie(typ="Abbuchung", limit=500)
    if hist.empty:
        st.info("Noch keine Warenausgänge erfasst.")
    else:
        fc1, fc2 = st.columns(2)
        jahr_wahl = fc1.selectbox("Jahr", ["Alle"] + zeitraum_jahre(hist), key="ausgang_jahr")
        monat_wahl = fc2.selectbox("Monat", ["Alle"] + MONATE, key="ausgang_monat")
        hist_gefiltert = filter_zeitraum(hist, jahr_wahl, monat_wahl)
        hist_gefiltert = hist_gefiltert.copy()
        hist_gefiltert["kunde"] = hist_gefiltert["kunde"].fillna("–")
        st.dataframe(
            hist_gefiltert[["datum", "artikel", "barcode", "menge", "kunde", "benutzer", "notiz"]].rename(columns={
                "datum": "Datum", "artikel": "Artikel", "barcode": "Barcode",
                "menge": "Menge", "kunde": "Kunde", "benutzer": "Benutzer", "notiz": "Notiz"
            }),
            use_container_width=True, hide_index=True
        )

# ===========================================================
# KUNDEN
# ===========================================================
elif seite == "Kunden":
    st.title("👤 Kunden")

    tab1, tab2 = st.tabs(["Kunde anlegen", "Kundenübersicht & erhaltene Ware"])

    # --------------------- Tab: Kunde anlegen ---------------------
    with tab1:
        with st.form("neuer_kunde", clear_on_submit=True):
            c1, c2 = st.columns(2)
            k_name = c1.text_input("Name / Firma *")
            k_kontakt = c2.text_input("Kontakt (E-Mail / Telefon)")
            k_adresse = st.text_input("Adresse")
            k_notiz = st.text_area("Notiz (optional)")
            submitted = st.form_submit_button("Kunde anlegen", type="primary")
            if submitted:
                if not k_name:
                    st.error("Bitte einen Namen eingeben.")
                else:
                    add_kunde(k_name, k_kontakt, k_adresse, k_notiz)
                    st.success(f"Kunde '{k_name}' wurde angelegt.")

    # --------------------- Tab: Kundenübersicht ---------------------
    with tab2:
        df_kunden = get_all_kunden()
        kid, kname = kunde_suche_auswahl(df_kunden, key_prefix="uebersicht_kunde", label="Kunde auswählen")

        if kid is not None:
            kunde = df_kunden[df_kunden["id"] == kid].iloc[0]

            c1, c2, c3 = st.columns(3)
            c1.write(f"**Kontakt:** {kunde['kontakt'] or '–'}")
            c2.write(f"**Adresse:** {kunde['adresse'] or '–'}")
            c3.write(f"**Notiz:** {kunde['notiz'] or '–'}")

            st.divider()
            st.subheader("📦 Erhaltene Ware")
            hist = get_historie(kunde_id=kid, typ="Abbuchung", limit=1000)
            if hist.empty:
                st.info("Dieser Kunde hat bisher keine Ware erhalten.")
            else:
                fc1, fc2 = st.columns(2)
                jahr_wahl = fc1.selectbox("Jahr", ["Alle"] + zeitraum_jahre(hist), key="kunde_hist_jahr")
                monat_wahl = fc2.selectbox("Monat", ["Alle"] + MONATE, key="kunde_hist_monat")
                hist_gefiltert = filter_zeitraum(hist, jahr_wahl, monat_wahl)

                st.dataframe(
                    hist_gefiltert[["datum", "artikel", "barcode", "menge", "benutzer", "notiz"]]
                    .rename(columns={
                        "datum": "Datum", "artikel": "Artikel", "barcode": "Barcode",
                        "menge": "Menge", "benutzer": "Benutzer", "notiz": "Notiz"
                    }),
                    use_container_width=True, hide_index=True
                )
                st.caption(f"Gesamtmenge erhalten: {int(hist_gefiltert['menge'].sum())} über {len(hist_gefiltert)} Buchung(en)")

            with st.expander("🗑️ Kunde löschen"):
                st.caption("Alle Aufträge des Kunden werden zurückgebucht und gelöscht. Bereits erfasste Buchungen bleiben vollständig und unverändert in der Historie erhalten.")
                if st.button("Kunde endgültig löschen", type="secondary"):
                    delete_kunde(kid, benutzer=st.session_state["benutzer_name"])
                    st.success("Kunde gelöscht.")
                    st.rerun()

# ===========================================================
# AUFTRÄGE (eigene Seite)
# ===========================================================
elif seite == "Aufträge":
    st.title("🧾 Aufträge")

    if "auftrag_detail_id" not in st.session_state:
        st.session_state["auftrag_detail_id"] = None

    # --------------------- Detailansicht ---------------------
    if st.session_state["auftrag_detail_id"] is not None:
        auftrag = get_auftrag(st.session_state["auftrag_detail_id"])
        if auftrag is None:
            st.session_state["auftrag_detail_id"] = None
            st.rerun()
        else:
            aid = int(auftrag["id"])
            status = auftrag["status"]
            farbe = "#d7f5df" if status == "bezahlt" else "#ffe1e1"
            textfarbe = "#16813d" if status == "bezahlt" else "#d3232f"

            st.markdown(f"""
                <div style="background:{farbe}; padding:14px 20px; border-radius:10px; margin-bottom:16px;">
                    <span style="font-weight:700; color:{textfarbe}; font-size:16px;">
                        Auftrag #{aid} – {auftrag['kunde']} – Status: {status.upper()}
                    </span><br>
                    <span style="color:#555; font-size:13px;">Erstellt am {auftrag['datum']}</span>
                </div>
            """, unsafe_allow_html=True)

            if st.button("⬅ Zurück zur Auftragsliste", key="zurueck_auftragsliste"):
                st.session_state["auftrag_detail_id"] = None
                st.rerun()

            s1, s2 = st.columns(2)
            if status != "bezahlt":
                if s1.button("✅ Als bezahlt markieren", type="primary", key="als_bezahlt"):
                    update_auftrag_status(aid, "bezahlt")
                    st.rerun()
            else:
                if s1.button("↩️ Als offen markieren", key="als_offen"):
                    update_auftrag_status(aid, "offen")
                    st.rerun()

            st.divider()
            st.subheader("Positionen")
            pos = get_auftrag_positionen(aid)
            if pos.empty:
                st.info("Dieser Auftrag enthält noch keine Artikel.")
            else:
                st.dataframe(
                    pos[["artikel", "barcode", "menge", "einzelpreis", "summe"]].rename(columns={
                        "artikel": "Artikel", "barcode": "Barcode", "menge": "Menge",
                        "einzelpreis": "Einzelpreis (€)", "summe": "Summe (€)"
                    }),
                    use_container_width=True, hide_index=True
                )
                gesamt = float(pos["summe"].sum())
                st.markdown(f"### Gesamtsumme: {gesamt:.2f} €")

                with st.expander("💶 Preis einer Position ändern (Sonderpreis)"):
                    pos_wahl = st.selectbox(
                        "Position",
                        pos.apply(lambda r: f"{r['id']} – {r['artikel']} ({r['menge']} Stk)", axis=1),
                        key="preis_pos_wahl"
                    )
                    pid = int(pos_wahl.split(" – ")[0])
                    aktueller_preis = float(pos[pos["id"] == pid]["einzelpreis"].iloc[0])
                    neuer_preis = st.number_input(
                        "Neuer Einzelpreis (€)", min_value=0.0, value=aktueller_preis, step=0.5,
                        format="%.2f", key="neuer_preis_input"
                    )
                    if st.button("Preis aktualisieren", key="preis_aktualisieren"):
                        update_position_preis(pid, float(neuer_preis))
                        st.success("Preis aktualisiert.")
                        st.rerun()

                with st.expander("🗑️ Position entfernen"):
                    pos_wahl2 = st.selectbox(
                        "Position entfernen",
                        pos.apply(lambda r: f"{r['id']} – {r['artikel']} ({r['menge']} Stk)", axis=1),
                        key="entfernen_pos_wahl"
                    )
                    if st.button("Position entfernen & Bestand zurückbuchen", type="secondary", key="pos_entfernen_btn"):
                        pid2 = int(pos_wahl2.split(" – ")[0])
                        remove_auftrag_position(pid2, benutzer=st.session_state["benutzer_name"])
                        st.success("Position entfernt, Bestand zurückgebucht.")
                        st.rerun()

            st.info("Neue Artikel können nur über 'Warenausgang' zu einem offenen Auftrag hinzugefügt werden.")

            with st.expander("🗑️ Gesamten Auftrag löschen"):
                st.caption("Alle Positionen werden zurückgebucht (Bestand wird wiederhergestellt). Die Buchungen bleiben in der Historie erhalten.")
                if st.button("Auftrag endgültig löschen", type="secondary", key="auftrag_loeschen_btn"):
                    delete_auftrag(aid, benutzer=st.session_state["benutzer_name"])
                    st.session_state["auftrag_detail_id"] = None
                    st.success("Auftrag gelöscht.")
                    st.rerun()

    # --------------------- Liste mit Filtern ---------------------
    else:
        alle = get_auftraege()
        if alle.empty:
            st.info("Es gibt noch keine Aufträge. Aufträge werden im Bereich 'Warenausgang' erstellt.")
        else:
            fc1, fc2, fc3 = st.columns(3)
            status_wahl = fc1.selectbox("Status", ["Alle", "offen", "bezahlt"], key="auftraege_status_filter")
            jahr_wahl = fc2.selectbox("Jahr", ["Alle"] + zeitraum_jahre(alle), key="auftraege_jahr_filter")
            monat_wahl = fc3.selectbox("Monat", ["Alle"] + MONATE, key="auftraege_monat_filter")

            df_kunden = get_all_kunden()
            st.markdown("**Nach Kunde filtern (optional):**")
            kunde_filter_id, _ = kunde_suche_auswahl(
                df_kunden, key_prefix="auftraege_kunde", label="Kunde", zusatz_optionen=["Alle"]
            )

            gefiltert = alle
            if status_wahl != "Alle":
                gefiltert = gefiltert[gefiltert["status"] == status_wahl]
            if kunde_filter_id is not None:
                gefiltert = gefiltert[gefiltert["kunde_id"] == kunde_filter_id]
            gefiltert = filter_zeitraum(gefiltert, jahr_wahl, monat_wahl)

            st.divider()

            if gefiltert.empty:
                st.info("Keine Aufträge für diesen Filter.")
            else:
                for _, row in gefiltert.iterrows():
                    farbe = "#d7f5df" if row["status"] == "bezahlt" else "#ffe1e1"
                    textfarbe = "#16813d" if row["status"] == "bezahlt" else "#d3232f"
                    lc, rc = st.columns([5, 1])
                    with lc:
                        st.markdown(f"""
                            <div style="background:{farbe}; padding:10px 16px; border-radius:8px; margin-bottom:8px;">
                                <b>Auftrag #{row['id']}</b> · {row['kunde']} · {row['datum']} · Summe: {row['summe']:.2f} € ·
                                <span style="color:{textfarbe}; font-weight:700;">{row['status'].upper()}</span>
                            </div>
                        """, unsafe_allow_html=True)
                    with rc:
                        if st.button("Öffnen", key=f"open_auftrag_list_{row['id']}"):
                            st.session_state["auftrag_detail_id"] = int(row["id"])
                            st.rerun()
                st.caption(f"{len(gefiltert)} von {len(alle)} Aufträgen angezeigt")

# ===========================================================
# LAGERORTE
# ===========================================================
elif seite == "Lagerorte":
    st.title("📍 Lagerorte")
    df = get_all_artikel()
    if df.empty:
        st.info("Noch keine Artikel angelegt.")
    else:
        orte = sorted([x for x in df["lagerort"].dropna().unique() if x])
        if not orte:
            st.info("Noch keine Lagerorte vergeben.")
        else:
            ort_wahl = st.selectbox("Lagerort auswählen", orte)
            gefiltert = df[df["lagerort"] == ort_wahl]
            anzeige = gefiltert[["barcode", "name", "kategorie", "bestand", "einheit", "mindestbestand"]].rename(
                columns={
                    "barcode": "Barcode", "name": "Name", "kategorie": "Kategorie",
                    "bestand": "Bestand", "einheit": "Einheit", "mindestbestand": "Mindestbestand"
                }
            )
            st.dataframe(markiere_mindestbestand(anzeige), use_container_width=True)
            st.caption("🔴 rot markiert = Bestand ist auf oder unter dem Mindestbestand")

        st.divider()
        st.subheader("Übersicht: Artikel je Lagerort")
        uebersicht = df.groupby(df["lagerort"].fillna("(kein Lagerort)")).agg(
            Anzahl_Artikel=("id", "count"),
            Gesamtbestand=("bestand", "sum")
        ).reset_index().rename(columns={"lagerort": "Lagerort"})
        st.dataframe(uebersicht, use_container_width=True, hide_index=True)

# ===========================================================
# HISTORIE (unveränderliches Protokoll)
# ===========================================================
elif seite == "Historie":
    st.title("📜 Buchungshistorie")
    st.caption("Vollständiges, unveränderliches Protokoll aller Buchungen – bleibt auch nach Löschung von Artikeln, Lagerorten oder Kunden vollständig erhalten.")
    df = get_historie(limit=5000)
    if df.empty:
        st.info("Noch keine Buchungen vorhanden.")
    else:
        fc1, fc2, fc3 = st.columns(3)
        typ_wahl = fc1.selectbox("Buchungstyp", ["Alle", "Zubuchung", "Abbuchung"], key="hist_typ_filter")
        jahr_wahl = fc2.selectbox("Jahr", ["Alle"] + zeitraum_jahre(df), key="hist_jahr_filter")
        monat_wahl = fc3.selectbox("Monat", ["Alle"] + MONATE, key="hist_monat_filter")

        gefiltert = df if typ_wahl == "Alle" else df[df["typ"] == typ_wahl]
        gefiltert = filter_zeitraum(gefiltert, jahr_wahl, monat_wahl)

        if gefiltert.empty:
            st.info("Keine Buchungen für diesen Filter.")
        else:
            anzeige = gefiltert.copy()
            anzeige["kunde"] = anzeige["kunde"].fillna("–")
            st.dataframe(
                anzeige.rename(columns={
                    "datum": "Datum", "artikel": "Artikel", "barcode": "Barcode", "lagerort": "Lagerort",
                    "typ": "Typ", "menge": "Menge", "notiz": "Notiz", "kunde": "Kunde", "benutzer": "Benutzer"
                })[["Datum", "Artikel", "Barcode", "Lagerort", "Typ", "Menge", "Kunde", "Benutzer", "Notiz"]],
                use_container_width=True, hide_index=True
            )
            st.caption(f"{len(gefiltert)} von {len(df)} Buchungen angezeigt")

# ===========================================================
# BENUTZERVERWALTUNG (nur Admin)
# ===========================================================
elif seite == "Benutzerverwaltung":
    st.title("🔐 Benutzerverwaltung")

    if not st.session_state["benutzer_ist_admin"]:
        st.error("Nur Administratoren haben Zugriff auf diesen Bereich.")
    else:
        tab1, tab2 = st.tabs(["Benutzer anlegen", "Benutzerübersicht"])

        with tab1:
            with st.form("neuer_benutzer", clear_on_submit=True):
                nb_name = st.text_input("Benutzername *")
                nb_pass = st.text_input("Passwort *", type="password")
                nb_pass2 = st.text_input("Passwort wiederholen *", type="password")
                nb_admin = st.checkbox("Administratorrechte geben")
                nb_submit = st.form_submit_button("Benutzer anlegen", type="primary")
                if nb_submit:
                    if not nb_name or not nb_pass:
                        st.error("Bitte Benutzername und Passwort ausfüllen.")
                    elif nb_pass != nb_pass2:
                        st.error("Die Passwörter stimmen nicht überein.")
                    elif len(nb_pass) < 6:
                        st.error("Das Passwort sollte mindestens 6 Zeichen haben.")
                    else:
                        ok, msg = benutzer_anlegen(nb_name.strip(), nb_pass, nb_admin)
                        if ok:
                            st.success(msg)
                        else:
                            st.error(msg)

        with tab2:
            df_b = get_all_benutzer()
            anzeige = df_b.copy()
            anzeige["ist_admin"] = anzeige["ist_admin"].map({1: "Ja", 0: "Nein"})
            st.dataframe(
                anzeige.rename(columns={
                    "benutzername": "Benutzername", "ist_admin": "Admin", "erstellt_am": "Angelegt am"
                })[["Benutzername", "Admin", "Angelegt am"]],
                use_container_width=True, hide_index=True
            )

            with st.expander("🗑️ Benutzer löschen"):
                wahl = st.selectbox(
                    "Benutzer auswählen",
                    df_b.apply(lambda r: f"{r['id']} – {r['benutzername']}", axis=1),
                    key="benutzer_loeschen_wahl"
                )
                if st.button("Benutzer endgültig löschen", type="secondary", key="benutzer_loeschen_btn"):
                    bid = int(wahl.split(" – ")[0])
                    gewaehlter_name = wahl.split(" – ", 1)[1]
                    gewaehlte_zeile = df_b[df_b["id"] == bid].iloc[0]
                    if gewaehlter_name == st.session_state["benutzer_name"]:
                        st.error("Du kannst dich nicht selbst löschen.")
                    elif int(gewaehlte_zeile["ist_admin"]) == 1 and anzahl_admins() <= 1:
                        st.error("Der letzte Administrator kann nicht gelöscht werden.")
                    else:
                        benutzer_loeschen(bid)
                        st.success("Benutzer gelöscht.")
                        st.rerun()
