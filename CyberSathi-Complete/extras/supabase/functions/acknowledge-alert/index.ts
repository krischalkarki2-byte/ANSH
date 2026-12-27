import { requireUser, readJson, requireUuid } from "../_shared/auth.ts";
import { corsHeaders, errorMessage, json } from "../_shared/http.ts";

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
  try {
    const { userId, admin } = await requireUser(request);
    const body = await readJson(request);
    const eventId = requireUuid(body.event_id, "event_id");
    const { data, error } = await admin.from("family_alerts")
      .update({ status: "acknowledged", acknowledged_at: new Date().toISOString() })
      .eq("event_id", eventId)
      .eq("recipient_id", userId)
      .select("event_id, status")
      .maybeSingle();
    if (error || !data) throw new Error("Alert not found or you are not its recipient");
    return json({ acknowledged: true, alert: data });
  } catch (error) { return json({ error: errorMessage(error) }, 400); }
});
