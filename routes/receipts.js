import express from "express";
import { supabaseAdmin, supabaseAsUser } from "../lib/supabase.js";

export const receiptsRouter = express.Router();

// ── Belege ───────────────────────────────────────────────────────────────────
// Die Bilder liegen im Bucket "receipts", und der ist privat. Eine feste
// Adresse gibt es deshalb nicht: Supabase liefert nur Adressen, die nach
// kurzer Zeit verfallen. Genau dafuer ist diese Route da. Sie beantwortet eine
// Anfrage fuer die ganze Liste, nicht eine pro Zeile.
//
// Warum der Umweg ueber den Server: Die Adressen werden mit dem geheimen
// Schluessel unterschrieben, und der darf die App nie erreichen.

// Wie lange eine Adresse gilt. Lang genug, um eine Liste anzusehen und einen
// Beleg zu oeffnen, kurz genug, dass ein kopierter Link schnell wertlos ist.
const GUELTIG_SEKUNDEN = 60 * 60;

const MAX_BELEGE = 200;

receiptsRouter.post("/receipts", async (req, res) => {
  try {
    const { jwt, limit } = req.body || {};

    if (!jwt) {
      return res.status(400).json({ error: "missing_jwt" });
    }

    const { data: userData, error: userErr } = await supabaseAsUser(jwt)
      .auth.getUser();

    if (userErr || !userData?.user) {
      console.error("receipts: Nutzer abgelehnt:", userErr?.message ?? "kein Nutzer");
      return res.status(401).json({ error: "invalid_user" });
    }

    const userId = userData.user.id;
    const anzahl = Math.min(Number(limit) || 50, MAX_BELEGE);

    // Gelesen wird mit dem Admin-Client, aber immer auf den eigenen Nutzer
    // eingegrenzt. Die Pruefung steht hier, weil der Admin-Client die
    // Zeilensicherheit umgeht.
    const { data: zeilen, error: leseFehler } = await supabaseAdmin
      .from("receipts_list")
      .select("*")
      .eq("user_id", userId)
      .order("created_at", { ascending: false })
      .limit(anzahl);

    if (leseFehler) {
      console.error("receipts: Lesen fehlgeschlagen:", leseFehler.message);
      return res.status(500).json({ error: "read_failed" });
    }

    const belege = zeilen ?? [];

    if (belege.length === 0) {
      return res.json({ ok: true, receipts: [] });
    }

    // Eine Anfrage fuer alle Pfade statt einer pro Beleg.
    const pfade = belege.map((b) => b.file_path);
    const { data: adressen, error: signFehler } = await supabaseAdmin
      .storage
      .from("receipts")
      .createSignedUrls(pfade, GUELTIG_SEKUNDEN);

    if (signFehler) {
      console.error("receipts: Adressen fehlgeschlagen:", signFehler.message);
      return res.status(500).json({ error: "sign_failed" });
    }

    // createSignedUrls antwortet in derselben Reihenfolge, kann aber je Eintrag
    // einen Fehler melden (etwa wenn die Datei geloescht wurde). Dann bleibt
    // die Adresse leer, und die Zeile wird trotzdem ausgeliefert: ein Beleg
    // ohne Bild ist besser als eine Liste, die ganz fehlt.
    const nachPfad = new Map();
    for (const eintrag of adressen ?? []) {
      nachPfad.set(eintrag.path, eintrag.error ? "" : (eintrag.signedUrl ?? ""));
    }

    // Posten in einer Anfrage fuer alle Belege, nicht eine pro Zeile.
    const { data: postenZeilen } = await supabaseAdmin
      .from("receipt_items")
      .select("receipt_id, pos, bezeichnung, brutto, mwst_satz, mwst_betrag")
      .in("receipt_id", belege.map((b) => b.id))
      .order("pos", { ascending: true });

    const postenNachBeleg = new Map();
    for (const zeile of postenZeilen ?? []) {
      const liste = postenNachBeleg.get(zeile.receipt_id) ?? [];
      liste.push(zeile);
      postenNachBeleg.set(zeile.receipt_id, liste);
    }

    const ergebnis = belege.map((b) => ({
      id: b.id,
      file_path: b.file_path,
      mime_type: b.mime_type ?? "",
      status: b.status ?? "",
      titel: b.titel ?? "",
      datum_text: b.datum_text ?? "",
      betrag_text: b.betrag_text ?? "",
      groesse_text: b.groesse_text ?? "",
      job_id: b.job_id ?? "",
      bild_url: nachPfad.get(b.file_path) ?? "",
      betrag_brutto: b.betrag_brutto,
      mwst_text: b.mwst_text ?? "",
      posten_brutto_text: b.posten_brutto_text ?? "",
      posten_mwst_text: b.posten_mwst_text ?? "",
      summe_weicht_ab: b.summe_weicht_ab ?? false,
      beschreibung: b.beschreibung ?? "",
      belegnummer: b.belegnummer ?? "",
      zahlungsart: b.zahlungsart ?? "",
      beleg_datum: b.beleg_datum ?? "",
      ai_fehler: b.ai_fehler ?? "",
      posten: postenNachBeleg.get(b.id) ?? [],
    }));

    return res.json({ ok: true, receipts: ergebnis });
  } catch (e) {
    console.error("receipts: unerwarteter Fehler:", e?.message ?? String(e));
    return res.status(500).json({ error: e?.message ?? String(e) });
  }
});

// ── Adresse eines einzelnen Belegbilds ───────────────────────────────────────
// Die Liste in der App kommt direkt aus der Datenbank, damit sie sich von
// selbst aktualisiert. Bilder gibt es dort keine. Die Detailansicht holt die
// Adresse deshalb einzeln, wenn sie geoeffnet wird.
receiptsRouter.post("/receipt-url", async (req, res) => {
  try {
    const { jwt, receipt_id } = req.body || {};

    if (!jwt || !receipt_id) {
      return res.status(400).json({ error: "missing_fields" });
    }

    const { data: userData, error: userErr } = await supabaseAsUser(jwt).auth.getUser();
    if (userErr || !userData?.user) {
      console.error("receipt-url: Nutzer abgelehnt:", userErr?.message ?? "kein Nutzer");
      return res.status(401).json({ error: "invalid_user" });
    }

    // Der Beleg muss dem Nutzer gehoeren. Der Admin-Client umgeht die
    // Zeilensicherheit, deshalb steht die Pruefung hier ausdruecklich.
    const { data: beleg, error: leseFehler } = await supabaseAdmin
      .from("receipts")
      .select("id, user_id, file_path")
      .eq("id", receipt_id)
      .eq("user_id", userData.user.id)
      .maybeSingle();

    if (leseFehler || !beleg) {
      return res.status(404).json({ error: "not_found" });
    }

    const { data: adresse, error: signFehler } = await supabaseAdmin
      .storage
      .from("receipts")
      .createSignedUrl(beleg.file_path, GUELTIG_SEKUNDEN);

    if (signFehler) {
      console.error("receipt-url: Adresse fehlgeschlagen:", signFehler.message);
      return res.status(500).json({ error: "sign_failed" });
    }

    return res.json({ ok: true, bild_url: adresse?.signedUrl ?? "" });
  } catch (e) {
    console.error("receipt-url: unerwarteter Fehler:", e?.message ?? String(e));
    return res.status(500).json({ error: e?.message ?? String(e) });
  }
});

// ── Auswertung der Belegbilder ───────────────────────────────────────────────
// Ein Beleg wird fotografiert und soll sich selbst ausfuellen. Der Nutzer soll
// dabei nicht warten: Der Aufruf nimmt die offenen Belege entgegen, antwortet
// sofort und arbeitet sie danach nacheinander ab. Die App sieht den Fortschritt
// am Status, indem sie die Liste neu laedt.
//
// Nacheinander und nicht gleichzeitig: Mehrere Bilder parallel an die KI zu
// schicken spart kaum Zeit, kostet aber Gleichzeitigkeit beim Anbieter und
// macht Fehler schwerer zuzuordnen.

// Auf einem Kassenbon geht es um Zahlen. Ein falsch gelesener Betrag faellt
// spaeter keinem auf und landet in der Buchhaltung, deshalb hier das groessere
// Modell und nicht Haiku.
const BELEG_MODELL = "claude-sonnet-5-5";

// Hoechstens so viele Belege pro Aufruf, damit ein Lauf ueberschaubar bleibt.
const MAX_PRO_LAUF = 10;

// Nach so vielen Minuten gilt ein Beleg, der auf "in_arbeit" steht, als
// liegengeblieben: dann wurde der Dienst mitten im Lauf beendet.
const STECKENGEBLIEBEN_MINUTEN = 10;

// Nach so vielen Fehlversuchen wird ein Beleg nicht mehr automatisch probiert.
const MAX_VERSUCHE = 3;

const BILD_TYPEN = ["image/jpeg", "image/png", "image/webp", "image/gif"];

let belegLaufAktiv = false;

const BELEG_PROMPT = `Du liest einen Kaufbeleg, eine Quittung oder eine Rechnung.

Gib ausschliesslich ein JSON-Objekt zurueck, ohne Text davor oder danach, mit genau diesen Feldern:

{
  "haendler": string|null,        // Name des Geschaefts oder Dienstleisters
  "beleg_datum": string|null,     // Datum des Belegs als YYYY-MM-DD
  "betrag_brutto": number|null,   // Endbetrag inklusive Steuer
  "betrag_netto": number|null,    // Betrag ohne Steuer
  "mwst_betrag": number|null,     // ausgewiesene Steuer in Euro
  "mwst_satz": number|null,       // Steuersatz in Prozent, etwa 19 oder 7
  "waehrung": string|null,        // dreistellig, etwa EUR
  "belegnummer": string|null,     // Rechnungs- oder Bonnummer
  "zahlungsart": string|null,     // bar, Karte, Ueberweisung, PayPal
  "beschreibung": string|null,    // eine kurze Bezeichnung, was gekauft wurde
  "posten": [                     // eine Zeile je Steuersatz, nicht je Artikel
    {
      "bezeichnung": string|null, // kurz, worum es in dieser Zeile geht
      "brutto": number|null,      // Summe dieser Zeile inklusive Steuer
      "mwst_satz": number|null,   // Steuersatz in Prozent
      "mwst_betrag": number|null  // Steuer dieser Zeile in Euro
    }
  ]
}

Regeln:
Zahlen als Zahl, nicht als Text, mit Punkt als Dezimaltrennzeichen und ohne Waehrungszeichen.
Was nicht sicher lesbar ist, bleibt null. Rate nicht und rechne nichts hoch.
Stehen mehrere Steuersaetze auf dem Beleg, nimm fuer "mwst_satz" den Satz mit dem groessten Anteil am Betrag.
Fasse die Artikel in "posten" nach Steuersatz zusammen: pro Steuersatz genau eine Zeile, nicht eine Zeile pro Artikel.
Die Bezeichnung einer Zeile beschreibt in wenigen Worten, was darin steckt, etwa "Buerobedarf" oder "Lebensmittel".
Gibt der Beleg keinen Steuersatz her, gib eine einzige Zeile mit dem Endbetrag und null als Satz zurueck.
Ist auf dem Bild kein Beleg zu erkennen, gib alle Felder als null und "posten" als leere Liste zurueck.`;

async function belegAuswerten(beleg) {
  // Das Bild liegt im privaten Bucket. Der Dienst holt es mit dem
  // Admin-Schluessel, die App bekommt es nie als Datei zu sehen.
  const { data: datei, error: ladeFehler } = await supabaseAdmin
    .storage
    .from("receipts")
    .download(beleg.file_path);

  if (ladeFehler || !datei) {
    throw new Error(`Datei nicht lesbar: ${ladeFehler?.message ?? "unbekannt"}`);
  }

  const mime = beleg.mime_type || "image/jpeg";
  const base64 = Buffer.from(await datei.arrayBuffer()).toString("base64");

  // Bilder und PDF gehen unterschiedlich an die KI.
  let inhalt;
  if (BILD_TYPEN.includes(mime)) {
    inhalt = { type: "image", source: { type: "base64", media_type: mime, data: base64 } };
  } else if (mime === "application/pdf") {
    inhalt = { type: "document", source: { type: "base64", media_type: "application/pdf", data: base64 } };
  } else {
    // HEIC vom iPhone landet hier. Lieber ehrlich abbrechen als ein Format
    // schicken, das die KI nicht annimmt.
    throw new Error(`Dateityp wird nicht unterstuetzt: ${mime}`);
  }

  const antwort = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": process.env.ANTHROPIC_API_KEY,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model: BELEG_MODELL,
      max_tokens: 2048,
      messages: [{ role: "user", content: [inhalt, { type: "text", text: BELEG_PROMPT }] }],
    }),
  });

  const daten = await antwort.json();

  if (!antwort.ok) {
    throw new Error(`KI abgelehnt (${antwort.status}): ${daten?.error?.message ?? "kein Grund genannt"}`);
  }

  // Die Antwort kann aus mehreren Bloecken bestehen und muss nicht mit Text
  // anfangen. Darum alle Textbloecke einsammeln statt nur den ersten zu nehmen.
  const text = (Array.isArray(daten?.content) ? daten.content : [])
    .filter((block) => block?.type === "text" && typeof block.text === "string")
    .map((block) => block.text)
    .join("")
    .trim();

  if (!text) {
    // Ohne Text wissen wir sonst nicht, woran es lag. Grund und Anfang der
    // Rohantwort gehen deshalb mit in den Fehler.
    const grund = daten?.stop_reason ?? "kein Grund genannt";
    const roh = JSON.stringify(daten ?? {}).slice(0, 200);
    throw new Error(`KI hat keinen Text geliefert (${grund}): ${roh}`);
  }

  // Manche Antworten kommen in einem Codeblock. Den Teil zwischen der ersten
  // geschweiften Klammer und der letzten nehmen, dann faellt das Drumherum weg.
  // Reicht das Antwortfenster nicht, bricht die Antwort mitten im JSON ab.
  if (daten?.stop_reason === "max_tokens") {
    throw new Error("Antwort war zu lang und wurde abgeschnitten");
  }

  const von = text.indexOf("{");
  const bis = text.lastIndexOf("}");
  if (von < 0 || bis < 0) throw new Error(`Antwort ist kein JSON: ${text.slice(0, 120)}`);

  return JSON.parse(text.slice(von, bis + 1));
}

function alsZahl(wert) {
  if (wert === null || wert === undefined || wert === "") return null;
  const zahl = typeof wert === "number" ? wert : Number(String(wert).replace(",", "."));
  return Number.isFinite(zahl) ? zahl : null;
}

function alsText(wert) {
  if (wert === null || wert === undefined) return null;
  const text = String(wert).trim();
  return text === "" ? null : text;
}

function alsDatum(wert) {
  const text = alsText(wert);
  if (!text) return null;
  // Nur ein echtes Datum durchlassen. Alles andere wuerde die Spalte ablehnen
  // und den ganzen Beleg scheitern lassen.
  return /^\d{4}-\d{2}-\d{2}$/.test(text) ? text : null;
}

async function belegeAbarbeiten(userId) {
  if (belegLaufAktiv) {
    console.log("receipts: Lauf laeuft bereits, dieser Aufruf wird uebersprungen");
    return;
  }
  belegLaufAktiv = true;

  try {
    const grenze = new Date(Date.now() - STECKENGEBLIEBEN_MINUTEN * 60 * 1000).toISOString();

    let abfrage = supabaseAdmin
      .from("receipts")
      .select("id, user_id, file_path, mime_type, status, versuche, in_arbeit_seit")
      .lt("versuche", MAX_VERSUCHE)
      .or(`status.eq.neu,and(status.eq.in_arbeit,in_arbeit_seit.lt.${grenze})`)
      .order("created_at", { ascending: true })
      .limit(MAX_PRO_LAUF);

    if (userId) abfrage = abfrage.eq("user_id", userId);

    const { data: offene, error: leseFehler } = await abfrage;

    if (leseFehler) {
      console.error("receipts: offene Belege nicht lesbar:", leseFehler.message);
      return;
    }

    for (const beleg of offene ?? []) {
      await supabaseAdmin
        .from("receipts")
        .update({
          status: "in_arbeit",
          in_arbeit_seit: new Date().toISOString(),
          versuche: (beleg.versuche ?? 0) + 1,
          updated_at: new Date().toISOString(),
        })
        .eq("id", beleg.id);

      try {
        const gelesen = await belegAuswerten(beleg);

        await supabaseAdmin
          .from("receipts")
          .update({
            haendler: alsText(gelesen.haendler),
            beleg_datum: alsDatum(gelesen.beleg_datum),
            betrag_brutto: alsZahl(gelesen.betrag_brutto),
            betrag_netto: alsZahl(gelesen.betrag_netto),
            mwst_betrag: alsZahl(gelesen.mwst_betrag),
            mwst_satz: alsZahl(gelesen.mwst_satz),
            waehrung: alsText(gelesen.waehrung) ?? "EUR",
            belegnummer: alsText(gelesen.belegnummer),
            zahlungsart: alsText(gelesen.zahlungsart),
            beschreibung: alsText(gelesen.beschreibung),
            status: "fertig",
            ai_fehler: null,
            verarbeitet_at: new Date().toISOString(),
            in_arbeit_seit: null,
            updated_at: new Date().toISOString(),
          })
          .eq("id", beleg.id);

        // Die Posten werden ersetzt, nicht ergaenzt: ein zweiter Lauf ueber
        // denselben Beleg soll die Liste nicht verdoppeln.
        await supabaseAdmin.from("receipt_items").delete().eq("receipt_id", beleg.id);

        const posten = Array.isArray(gelesen.posten) ? gelesen.posten : [];
        const zeilen = posten
          .map((zeile, i) => ({
            receipt_id: beleg.id,
            user_id: beleg.user_id,
            pos: i + 1,
            bezeichnung: alsText(zeile?.bezeichnung),
            brutto: alsZahl(zeile?.brutto),
            mwst_satz: alsZahl(zeile?.mwst_satz),
            mwst_betrag: alsZahl(zeile?.mwst_betrag),
          }))
          .filter((zeile) => zeile.brutto !== null || zeile.bezeichnung !== null);

        if (zeilen.length > 0) {
          const { error: postenFehler } = await supabaseAdmin
            .from("receipt_items")
            .insert(zeilen);

          // Ein Fehler hier soll den Beleg nicht auf "fehler" setzen: die
          // Kopfdaten stehen schon, und die Posten lassen sich nachtragen.
          if (postenFehler) {
            console.error(`receipts: Posten zu ${beleg.id} nicht gespeichert:`, postenFehler.message);
          }
        }

        console.log(`receipts: Beleg ${beleg.id} ausgewertet, ${zeilen.length} Posten`);
      } catch (e) {
        const grund = e?.message ?? String(e);
        console.error(`receipts: Beleg ${beleg.id} fehlgeschlagen:`, grund);

        await supabaseAdmin
          .from("receipts")
          .update({
            status: "fehler",
            ai_fehler: grund.slice(0, 500),
            in_arbeit_seit: null,
            updated_at: new Date().toISOString(),
          })
          .eq("id", beleg.id);
      }
    }
  } finally {
    belegLaufAktiv = false;
  }
}

// Zwei Aufrufer, ein Weg: die App nach dem Hochladen (mit jwt, nur eigene
// Belege) und der Cron als Netz (mit Geheimnis, alle Nutzer).
// Loeschen heisst: Zeile weg und Bild weg. Bliebe das Bild im Speicher
// liegen, wuerde der Storage-Trigger daraus spaeter wieder einen Beleg bauen.
// Die Posten haengen per Cascade an der Zeile und gehen von selbst mit.
receiptsRouter.post("/delete-receipt", async (req, res) => {
  try {
    const { jwt, receipt_id } = req.body || {};

    if (!jwt || !receipt_id) {
      return res.status(400).json({ error: "missing_fields" });
    }

    const { data: userData, error: userErr } = await supabaseAsUser(jwt).auth.getUser();
    if (userErr || !userData?.user) {
      console.error("delete-receipt: Nutzer abgelehnt:", userErr?.message ?? "kein Nutzer");
      return res.status(401).json({ error: "invalid_user" });
    }

    const userId = userData.user.id;

    const { data: beleg, error: leseFehler } = await supabaseAdmin
      .from("receipts")
      .select("id, file_path")
      .eq("id", receipt_id)
      .eq("user_id", userId)
      .maybeSingle();

    if (leseFehler || !beleg) {
      return res.status(404).json({ error: "not_found" });
    }

    // Erst das Bild. Schlaegt das fehl, bleibt die Zeile stehen und der
    // Nutzer sieht den Beleg weiterhin, statt eine Leiche im Speicher zu haben.
    if (beleg.file_path) {
      const { error: dateiFehler } = await supabaseAdmin
        .storage
        .from("receipts")
        .remove([beleg.file_path]);

      if (dateiFehler) {
        console.error("delete-receipt: Bild nicht geloescht:", dateiFehler.message);
        return res.status(500).json({ error: "file_delete_failed" });
      }
    }

    const { error: zeileFehler } = await supabaseAdmin
      .from("receipts")
      .delete()
      .eq("id", receipt_id)
      .eq("user_id", userId);

    if (zeileFehler) {
      console.error("delete-receipt: Zeile nicht geloescht:", zeileFehler.message);
      return res.status(500).json({ error: "row_delete_failed" });
    }

    return res.json({ ok: true });
  } catch (e) {
    console.error("delete-receipt: unerwarteter Fehler:", e?.message ?? String(e));
    return res.status(500).json({ error: e?.message ?? String(e) });
  }
});

// Ein Beleg, dessen Auswertung gescheitert ist, soll sich mit einem Griff
// wiederholen lassen. Zuruecksetzen und neu anstossen gehoeren zusammen,
// deshalb steht beides hier und nicht halb in der App.
receiptsRouter.post("/retry-receipt", async (req, res) => {
  try {
    const { jwt, receipt_id } = req.body || {};

    if (!jwt || !receipt_id) {
      return res.status(400).json({ error: "missing_fields" });
    }

    const { data: userData, error: userErr } = await supabaseAsUser(jwt).auth.getUser();
    if (userErr || !userData?.user) {
      console.error("retry-receipt: Nutzer abgelehnt:", userErr?.message ?? "kein Nutzer");
      return res.status(401).json({ error: "invalid_user" });
    }

    const userId = userData.user.id;

    // Nur der eigene Beleg, und nur ein gescheiterter. Einen laufenden Beleg
    // zurueckzusetzen wuerde ihn doppelt auswerten.
    const { data: beleg, error: leseFehler } = await supabaseAdmin
      .from("receipts")
      .select("id, status")
      .eq("id", receipt_id)
      .eq("user_id", userId)
      .maybeSingle();

    if (leseFehler || !beleg) {
      return res.status(404).json({ error: "not_found" });
    }

    if (beleg.status !== "fehler") {
      return res.status(409).json({ error: "nicht_fehlerhaft" });
    }

    const { error: schreibFehler } = await supabaseAdmin
      .from("receipts")
      .update({
        status: "neu",
        ai_fehler: null,
        versuche: 0,
        in_arbeit_seit: null,
      })
      .eq("id", receipt_id)
      .eq("user_id", userId);

    if (schreibFehler) {
      console.error("retry-receipt: Zuruecksetzen fehlgeschlagen:", schreibFehler.message);
      return res.status(500).json({ error: "reset_failed" });
    }

    res.json({ ok: true });

    // Bewusst ohne await: der Lauf arbeitet weiter, nachdem die Antwort raus ist.
    belegeAbarbeiten(userId).catch((e) => {
      console.error("receipts: Lauf abgebrochen:", e?.message ?? String(e));
    });
  } catch (e) {
    console.error("retry-receipt: unerwarteter Fehler:", e?.message ?? String(e));
    if (!res.headersSent) {
      return res.status(500).json({ error: e?.message ?? String(e) });
    }
  }
});

receiptsRouter.post("/process-receipts", async (req, res) => {
  try {
    const secret = req.headers["x-cron-secret"];
    let userId = null;

    if (secret) {
      if (secret !== process.env.CRON_SECRET) {
        return res.status(401).json({ error: "unauthorized" });
      }
    } else {
      const { jwt } = req.body || {};
      if (!jwt) return res.status(400).json({ error: "missing_jwt" });

      const { data: userData, error: userErr } = await supabaseAsUser(jwt).auth.getUser();
      if (userErr || !userData?.user) {
        console.error("process-receipts: Nutzer abgelehnt:", userErr?.message ?? "kein Nutzer");
        return res.status(401).json({ error: "invalid_user" });
      }
      userId = userData.user.id;
    }

    // Erst antworten, dann arbeiten. Die App soll nicht auf die KI warten.
    res.json({ ok: true, gestartet: true });

    // Bewusst ohne await: der Lauf laeuft weiter, nachdem die Antwort raus ist.
    belegeAbarbeiten(userId).catch((e) => {
      console.error("receipts: Lauf abgebrochen:", e?.message ?? String(e));
    });
  } catch (e) {
    console.error("process-receipts: unerwarteter Fehler:", e?.message ?? String(e));
    if (!res.headersSent) {
      return res.status(500).json({ error: e?.message ?? String(e) });
    }
  }
});
