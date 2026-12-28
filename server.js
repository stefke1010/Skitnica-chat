const express = require("express");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const { promisify } = require("util");
const pbkdf2Async = promisify(crypto.pbkdf2);
const { createClient } = require("@libsql/client/web");

const app = express();
app.use(express.json({ limit: "20kb" }));

// Ne dozvoljavamo preuzimanje serverskog koda i konfiguracionih fajlova.
app.use((req, res, next) => {
    const zabranjenePutanje = new Set([
        "/server.js", "/package.json", "/package-lock.json", "/.env.example", "/readme.md"
    ]);
    if (zabranjenePutanje.has(req.path.toLowerCase())) return res.sendStatus(404);
    next();
});

// Statičke stranice i postojeći CSS/slike iz korena projekta.
app.use(express.static(__dirname, { dotfiles: "deny" }));

let db;
let schemaReady;

function getDb() {
    if (db) return db;

    const url = process.env.TURSO_DATABASE_URL;
    const authToken = process.env.TURSO_AUTH_TOKEN;

    if (!url || !authToken) {
        throw new Error("Nedostaju TURSO_DATABASE_URL ili TURSO_AUTH_TOKEN promenljive.");
    }

    db = createClient({ url, authToken });
    return db;
}

async function pripremiBazu() {
    if (schemaReady) return schemaReady;

    schemaReady = (async () => {
        const baza = getDb();

        // Kreiranje svih tabela u jednom DB pozivu ubrzava prvo pokretanje servera.
        await baza.batch([
            `
                CREATE TABLE IF NOT EXISTS korisnici (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nick TEXT NOT NULL,
                    nick_key TEXT NOT NULL UNIQUE,
                    ime TEXT NOT NULL,
                    lozinka_hash TEXT NOT NULL,
                    pol TEXT NOT NULL,
                    datum_rodjenja TEXT NOT NULL,
                    drzava TEXT NOT NULL,
                    o_sebi TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            `,
            `
                CREATE TABLE IF NOT EXISTS sigurnosni_izazovi (
                    id TEXT PRIMARY KEY,
                    odgovor_hash TEXT NOT NULL,
                    istice INTEGER NOT NULL
                )
            `,
            `
                CREATE TABLE IF NOT EXISTS sesije (
                    token_hash TEXT PRIMARY KEY,
                    korisnik_id INTEGER NOT NULL,
                    istice INTEGER NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (korisnik_id) REFERENCES korisnici(id) ON DELETE CASCADE
                )
            `
        ], "write");
    })().catch((greska) => {
        schemaReady = null;
        throw greska;
    });

    return schemaReady;
}

function normalizujNick(nick) {
    return String(nick || "").normalize("NFKC").trim();
}

function hashOdgovora(id, odgovor) {
    const tajna = process.env.CAPTCHA_SECRET || process.env.TURSO_AUTH_TOKEN;
    if (!tajna) throw new Error("Nedostaje CAPTCHA_SECRET.");
    return crypto.createHash("sha256")
        .update(id + ":" + String(odgovor).trim() + ":" + tajna)
        .digest("hex");
}

function sigurnoJednako(a, b) {
    const prvi = Buffer.from(String(a));
    const drugi = Buffer.from(String(b));
    return prvi.length === drugi.length && crypto.timingSafeEqual(prvi, drugi);
}

function generisiLozinku() {
    const znakovi = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@_-!";
    let lozinka = "";
    for (let i = 0; i < 16; i++) {
        lozinka += znakovi[crypto.randomInt(0, znakovi.length)];
    }
    return lozinka;
}

function validanDatum(datum) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(datum || ""))) return false;
    const parsed = new Date(datum + "T00:00:00.000Z");
    if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== datum) return false;

    const danas = new Date();
    const rodjendan = new Date(datum + "T00:00:00.000Z");
    let godine = danas.getUTCFullYear() - rodjendan.getUTCFullYear();
    const prosaoRodjendan =
        danas.getUTCMonth() > rodjendan.getUTCMonth() ||
        (danas.getUTCMonth() === rodjendan.getUTCMonth() && danas.getUTCDate() >= rodjendan.getUTCDate());

    if (!prosaoRodjendan) godine--;
    return godine >= 13;
}

app.get("/api/nick/provera", async (req, res) => {
    try {
        await pripremiBazu();

        const nick = normalizujNick(req.query.nick);
        if (nick.length < 4 || nick.length > 24 || !/^[\p{L}\p{N}_.-]+$/u.test(nick)) {
            return res.status(400).json({
                slobodan: false,
                poruka: "Nadimak mora imati 4–24 znaka. Dozvoljena su slova, brojevi, tačka, crta i donja crta."
            });
        }

        const rezultat = await getDb().execute({
            sql: "SELECT id FROM korisnici WHERE nick_key = ? LIMIT 1",
            args: [nick.toLocaleLowerCase("sr")]
        });

        return res.json({
            slobodan: rezultat.rows.length === 0,
            poruka: rezultat.rows.length === 0 ? "Nadimak je slobodan." : "Taj nadimak je već zauzet."
        });
    } catch (greska) {
        console.error("Provera nadimka:", greska);
        return res.status(500).json({ poruka: "Provera trenutno nije uspela." });
    }
});

app.post("/api/registracija/priprema", async (req, res) => {
    try {
        await pripremiBazu();

        const znakovi = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let odgovor = "";
        for (let i = 0; i < 6; i++) odgovor += znakovi[crypto.randomInt(0, znakovi.length)];

        const id = crypto.randomUUID();
        const istice = Math.floor(Date.now() / 1000) + 10 * 60;
        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="220" height="70" viewBox="0 0 220 70">
            <rect width="220" height="70" fill="#f3e8ff"/>
            <path d="M5 20 L215 48 M10 55 L210 12 M15 8 L190 64" stroke="#8b5cf6" stroke-width="2" opacity=".45"/>
            <text x="110" y="47" text-anchor="middle" font-family="monospace" font-size="32" font-weight="bold" letter-spacing="7" fill="#35105f">${odgovor}</text>
        </svg>`;
        const captchaSvg = "data:image/svg+xml;base64," + Buffer.from(svg).toString("base64");

        await getDb().batch([
            {
                sql: "INSERT INTO sigurnosni_izazovi (id, odgovor_hash, istice) VALUES (?, ?, ?)",
                args: [id, hashOdgovora(id, odgovor), istice]
            },
            {
                sql: "DELETE FROM sigurnosni_izazovi WHERE istice < ?",
                args: [Math.floor(Date.now() / 1000)]
            }
        ], "write");

        return res.json({
            generisanaLozinka: generisiLozinku(),
            sigurnosniKod: { id, captchaSvg }
        });
    } catch (greska) {
        console.error("Priprema registracije:", greska);
        return res.status(500).json({ poruka: "Priprema registracije trenutno nije uspela." });
    }
});

app.post("/api/registracija", async (req, res) => {
    try {
        await pripremiBazu();

        const nick = normalizujNick(req.body.nick);
        const ime = String(req.body.ime || "").trim();
        const lozinka = String(req.body.lozinka || "");
        const pol = String(req.body.pol || "");
        const datumRodjenja = String(req.body.datumRodjenja || "");
        const drzava = String(req.body.drzava || "");
        const oSebi = String(req.body.oSebi || "").trim();
        const izazovId = String(req.body.izazovId || "");
        const odgovorKoda = String(req.body.odgovorKoda || "").trim();

        if (nick.length < 4 || nick.length > 24 || !/^[\p{L}\p{N}_.-]+$/u.test(nick)) {
            return res.status(400).json({ poruka: "Nadimak nije ispravan." });
        }
        if (ime.length < 2 || ime.length > 50) {
            return res.status(400).json({ poruka: "Ime mora imati između 2 i 50 znakova." });
        }
        if (lozinka.length < 10 || Buffer.byteLength(lozinka, "utf8") > 72) {
            return res.status(400).json({ poruka: "Lozinka mora imati najmanje 10 znakova." });
        }
        if (!["muski", "zenski", "drugo", "ne_zelim"].includes(pol)) {
            return res.status(400).json({ poruka: "Izaberite pol." });
        }
        if (!validanDatum(datumRodjenja)) {
            return res.status(400).json({ poruka: "Registracija je dostupna osobama od 13 godina naviše. Proverite datum rođenja." });
        }
        if (!["Srbija", "Crna Gora", "Bosna i Hercegovina", "Hrvatska"].includes(drzava)) {
            return res.status(400).json({ poruka: "Izaberite državu sa liste." });
        }
        if (oSebi.length > 300) {
            return res.status(400).json({ poruka: "Opis o sebi može imati najviše 300 znakova." });
        }
        if (!izazovId || !odgovorKoda) {
            return res.status(400).json({ poruka: "Prepišite sigurnosni zadatak sa ekrana." });
        }

        const baza = getDb();
        const nickKey = nick.toLocaleLowerCase("sr");

        // Ova dva nezavisna čitanja idu paralelno umesto jedno za drugim.
        const [izazov, postoji] = await Promise.all([
            baza.execute({
                sql: "SELECT odgovor_hash, istice FROM sigurnosni_izazovi WHERE id = ? LIMIT 1",
                args: [izazovId]
            }),
            baza.execute({
                sql: "SELECT id FROM korisnici WHERE nick_key = ? LIMIT 1",
                args: [nickKey]
            })
        ]);

        if (!izazov.rows.length || Number(izazov.rows[0].istice) < Math.floor(Date.now() / 1000)) {
            return res.status(400).json({ poruka: "Sigurnosni zadatak je istekao. Osvežite ga i pokušajte ponovo." });
        }

        const ocekivaniHash = hashOdgovora(izazovId, odgovorKoda);
        if (!sigurnoJednako(ocekivaniHash, izazov.rows[0].odgovor_hash)) {
            return res.status(400).json({ poruka: "Sigurnosni kod nije tačan." });
        }

        if (postoji.rows.length) {
            return res.status(409).json({ poruka: "Taj nadimak je u međuvremenu zauzet. Izaberite drugi." });
        }

        // Sigurnosni izazov troši se tek kada su svi podaci provereni.
        await baza.execute({
            sql: "DELETE FROM sigurnosni_izazovi WHERE id = ?",
            args: [izazovId]
        });

        if (postoji.rows.length) {
            return res.status(409).json({ poruka: "Taj nadimak je u međuvremenu zauzet. Izaberite drugi." });
        }

        const lozinkaHash = await hashLozinke(lozinka);
        const rezultatRegistracije = await baza.execute({
            sql: `INSERT INTO korisnici
                (nick, nick_key, ime, lozinka_hash, pol, datum_rodjenja, drzava, o_sebi)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            args: [nick, nickKey, ime, lozinkaHash, pol, datumRodjenja, drzava, oSebi]
        });

        const korisnickiId = Number(rezultatRegistracije.lastInsertRowid);

        return res.status(201).json({
            uspesno: true,
            id: korisnickiId,
            nick,
            poruka: "Registracija je uspešno završena."
        });
    } catch (greska) {
        console.error("Registracija:", greska);
        if (String(greska.message || "").includes("UNIQUE constraint failed")) {
            return res.status(409).json({ poruka: "Taj nadimak je već zauzet." });
        }
        return res.status(500).json({ poruka: "Registracija trenutno nije uspela. Pokušajte ponovo kasnije." });
    }
});

const PBKDF2_ITERACIJE = 600000;
const PBKDF2_DUZINA = 32;

async function hashLozinke(lozinka) {
    const salt = crypto.randomBytes(16);
    const izvedeni = await pbkdf2Async(lozinka, salt, PBKDF2_ITERACIJE, PBKDF2_DUZINA, "sha256");
    return [
        "pbkdf2",
        "sha256",
        PBKDF2_ITERACIJE,
        salt.toString("hex"),
        izvedeni.toString("hex")
    ].join("$");
}

async function proveriLozinku(lozinka, sacuvaniHash) {
    const delovi = String(sacuvaniHash || "").split("$");

    if (delovi.length === 5 && delovi[0] === "pbkdf2" && delovi[1] === "sha256") {
        const iteracije = Number(delovi[2]);
        if (!Number.isInteger(iteracije) || iteracije < 100000 || iteracije > 1000000) return false;

        const salt = Buffer.from(delovi[3], "hex");
        const ocekivani = Buffer.from(delovi[4], "hex");
        if (salt.length !== 16 || ocekivani.length !== PBKDF2_DUZINA) return false;

        const izvedeni = await pbkdf2Async(lozinka, salt, iteracije, ocekivani.length, "sha256");
        return crypto.timingSafeEqual(izvedeni, ocekivani);
    }

    // Postojeći bcrypt nalozi se podržavaju i automatski migriraju pri uspešnoj prijavi.
    if (/^\$2[aby]\$/.test(String(sacuvaniHash || ""))) {
        return bcrypt.compare(lozinka, sacuvaniHash);
    }

    return false;
}

function hashSesije(token) {
    return crypto.createHash("sha256").update(String(token)).digest("hex");
}

function procitajKolacice(req) {
    const zaglavlje = req.headers.cookie || "";
    const kolacici = {};
    for (const deo of zaglavlje.split(";")) {
        const indeks = deo.indexOf("=");
        if (indeks < 0) continue;
        const ime = deo.slice(0, indeks).trim();
        const vrednost = deo.slice(indeks + 1).trim();
        try { kolacici[ime] = decodeURIComponent(vrednost); } catch (_) {}
    }
    return kolacici;
}

function postaviKolacicSesije(res, token, maxAge) {
    const delovi = [
        "skitnica_sesija=" + encodeURIComponent(token),
        "Path=/",
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Max-Age=" + maxAge
    ];
    res.setHeader("Set-Cookie", delovi.join("; "));
}

app.post("/api/prijava", async (req, res) => {
    const ukupnoStart = Date.now();
    const vremena = {};
    let formatLozinke = "nepoznat";
    try {
        let t = Date.now();
        await pripremiBazu();
        vremena.pripremaBaze = Date.now() - t;

        const identifikator = normalizujNick(req.body.identifikator ?? req.body.nick);
        const lozinka = String(req.body.lozinka || "");

        if (!identifikator || !lozinka || lozinka.length > 72) {
            return res.status(400).json({ poruka: "Unesite nick ili ID i lozinku." });
        }

        const moguciId = /^\d+$/.test(identifikator) && Number.isSafeInteger(Number(identifikator))
            ? Number(identifikator)
            : -1;

        t = Date.now();
        const rezultat = await getDb().execute({
            sql: "SELECT id, nick, ime, lozinka_hash FROM korisnici WHERE nick_key = ? OR id = ? LIMIT 1",
            args: [identifikator.toLocaleLowerCase("sr"), moguciId]
        });
        vremena.upitKorisnika = Date.now() - t;

        if (!rezultat.rows.length) {
            res.setHeader("Server-Timing", `db-user;dur=${vremena.upitKorisnika}`);
            return res.status(401).json({ poruka: "Nadimak ili lozinka nisu ispravni." });
        }

        const korisnik = rezultat.rows[0];
        t = Date.now();
        const stariBcryptHash = /^\$2[aby]\$/.test(String(korisnik.lozinka_hash || ""));
        formatLozinke = stariBcryptHash ? "bcrypt-stari" : "pbkdf2";
        const ispravnaLozinka = await proveriLozinku(lozinka, korisnik.lozinka_hash);
        vremena.proveraLozinke = Date.now() - t;
        if (!ispravnaLozinka) {
            res.setHeader("Server-Timing", `db-user;dur=${vremena.upitKorisnika}, password-check;dur=${vremena.proveraLozinke}`);
            return res.status(401).json({ poruka: "Nadimak ili lozinka nisu ispravni." });
        }

        // Nakon prve uspešne prijave stari bcrypt hash zamenjujemo bržim asinhronim PBKDF2 formatom.
        if (stariBcryptHash) {
            t = Date.now();
            const noviHash = await hashLozinke(lozinka);
            await getDb().execute({
                sql: "UPDATE korisnici SET lozinka_hash = ? WHERE id = ?",
                args: [noviHash, Number(korisnik.id)]
            });
            vremena.migracijaLozinke = Date.now() - t;
            formatLozinke = "pbkdf2-migriran";
        }

        const token = crypto.randomBytes(32).toString("hex");
        const tokenHash = hashSesije(token);
        const istice = Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60;

        t = Date.now();
        await getDb().execute({
            sql: "INSERT INTO sesije (token_hash, korisnik_id, istice) VALUES (?, ?, ?)",
            args: [tokenHash, Number(korisnik.id), istice]
        });
        vremena.upisSesije = Date.now() - t;

        postaviKolacicSesije(res, token, 7 * 24 * 60 * 60);
        vremena.ukupno = Date.now() - ukupnoStart;
        vremena.formatLozinke = formatLozinke;
        res.setHeader("Server-Timing",
            `db-user;dur=${vremena.upitKorisnika}, password-check;dur=${vremena.proveraLozinke}, db-session;dur=${vremena.upisSesije}`);
        console.log("Vremena prijave (ms):", vremena);

        return res.json({
            uspesno: true,
            poruka: "Uspešno ste prijavljeni.",
            korisnik: { id: Number(korisnik.id), nick: korisnik.nick, ime: korisnik.ime }
        });
    } catch (greska) {
        console.error("Prijava:", greska);
        return res.status(500).json({ poruka: "Prijava trenutno nije uspela." });
    }
});

app.get("/api/me", async (req, res) => {
    try {
        await pripremiBazu();
        const token = procitajKolacice(req).skitnica_sesija;
        if (!token || token.length > 200) {
            return res.status(401).json({ prijavljen: false });
        }

        const rezultat = await getDb().execute({
            sql: `SELECT k.id, k.nick, k.ime, s.istice
                  FROM sesije s
                  JOIN korisnici k ON k.id = s.korisnik_id
                  WHERE s.token_hash = ? LIMIT 1`,
            args: [hashSesije(token)]
        });

        if (!rezultat.rows.length || Number(rezultat.rows[0].istice) < Math.floor(Date.now() / 1000)) {
            await getDb().execute({ sql: "DELETE FROM sesije WHERE token_hash = ?", args: [hashSesije(token)] });
            postaviKolacicSesije(res, "", 0);
            return res.status(401).json({ prijavljen: false });
        }

        const korisnik = rezultat.rows[0];
        return res.json({
            prijavljen: true,
            korisnik: { id: Number(korisnik.id), nick: korisnik.nick, ime: korisnik.ime }
        });
    } catch (greska) {
        console.error("Provera sesije:", greska);
        return res.status(500).json({ poruka: "Provera prijave trenutno nije uspela." });
    }
});

app.post("/api/odjava", async (req, res) => {
    try {
        await pripremiBazu();
        const token = procitajKolacice(req).skitnica_sesija;
        if (token && token.length <= 200) {
            await getDb().execute({
                sql: "DELETE FROM sesije WHERE token_hash = ?",
                args: [hashSesije(token)]
            });
        }
        postaviKolacicSesije(res, "", 0);
        return res.json({ uspesno: true, poruka: "Uspešno ste se odjavili." });
    } catch (greska) {
        console.error("Odjava:", greska);
        return res.status(500).json({ poruka: "Odjava trenutno nije uspela." });
    }
});

app.get("/api/status", (req, res) => {
    res.json({ ok: true, service: "Skitnica chat API" });
});

const PORT = Number(process.env.PORT) || 8080;

// Wasmer Edge prosleđuje HTTP zahteve na port aplikacije.
if (require.main === module) {
    app.listen(PORT, "0.0.0.0", () => {
        console.log(`Skitnica-chat sluša na portu ${PORT}`);
    });
}

module.exports = app;
