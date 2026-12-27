import { requireUser, readJson, requireUuid } from "../_shared/auth.ts";
import { corsHeaders, errorMessage, json } from "../_shared/http.ts";

const severities = new Set(["high", "known_threat"]);
const categories = new Set(["BANK", "GOVERNMENT", "CREDENTIAL", "REWARD", "OTHER"]);

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
  try {
    const { userId, admin } = await requireUser(request);
    const body = await readJson(request);
    const id = requireUuid(body.id, "id");
    const severity = typeof body.severity === "string" ? body.severity : "";
    const category = typeof body.category === "string" ? body.category : "";
    if (!severities.has(severity)) throw new Error("Only high-risk events can be shared");
    if (!categories.has(category)) throw new Error("Invalid event category");

    // Only event metadata is accepted. The API intentionally ignores all other input fields.
    const { data: existing } = await admin.from("security_events").select("owner_id").eq("id", id).maybeSingle();
    if (existing && existing.owner_id !== userId) throw new Error("Event identifier already belongs to another account");
    if (!existing) {
      const { error: insertError } = await admin.from("security_events").insert({
        id, owner_id: userId, severity, category, source: "SMS",
      });
      if (insertError) throw insertError;
    }

    const { data: links, error: linksError } = await admin.from("family_connections")
      .select("family_user_id")
      .eq("protected_user_id", userId)
      .eq("status", "active")
      .not("family_user_id", "is", null);
    if (linksError) throw linksError;
    const recipientIds = [...new Set((links || []).map((link) => link.family_user_id).filter(Boolean))];
    if (recipientIds.length) {
      const rows = recipientIds.map((recipient_id) => ({ event_id: id, recipient_id }));
      const { error: alertError } = await admin.from("family_alerts").upsert(rows, { onConflict: "event_id,recipient_id", ignoreDuplicates: true });
      if (alertError) throw alertError;
    }
    return json({ accepted: true, event_id: id, family_alerts_created: recipientIds.length });
  } catch (error) { return json({ error: errorMessage(error) }, 400); }
});
