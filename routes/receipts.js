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
    }));

    return res.json({ ok: true, receipts: ergebnis });
  } catch (e) {
    console.error("receipts: unerwarteter Fehler:", e?.message ?? String(e));
    return res.status(500).json({ error: e?.message ?? String(e) });
  }
});
