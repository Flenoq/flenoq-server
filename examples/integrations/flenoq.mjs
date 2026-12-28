// Reference adapter for Zapier Code, Supabase Edge Functions and Twenty workflows.
// Credentials must come from the host platform's secret store, never from input.
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class FlenoqError extends Error {
  constructor(status = 0) {
    super(status ? "Flenoq HTTP " + status : "Flenoq connection failed");
    this.status = status;
    this.retryable = status === 0 || status === 408 || status === 429 || status >= 500;
  }
}

export function createFlenoq({url, tenant, workspace, token, fetcher = fetch}) {
  const base = new URL(url);
  if ((base.protocol !== "https:" && !(base.protocol === "http:" &&
      ["localhost", "127.0.0.1", "[::1]"].includes(base.hostname))) ||
      base.username || base.password || base.search || base.hash ||
      (base.pathname !== "/" && base.pathname !== "") ||
      !uuid.test(tenant) || !uuid.test(workspace) || !token) {
    throw new Error("Invalid Flenoq configuration");
  }
  const prefix = base.origin + "/v1/tenants/" + tenant + "/workspaces/" + workspace;
  async function post(path, body, idempotency) {
    const headers = {"Content-Type": "application/json", Authorization: "Bearer " + token};
    if (idempotency) headers["Idempotency-Key"] = idempotency;
    let response;
    try {
      response = await fetcher(prefix + path, {method: "POST", headers,
        body: JSON.stringify(body), redirect: "error", signal: AbortSignal.timeout(10000)});
    } catch { throw new FlenoqError(); }
    if (!response.ok) throw new FlenoqError(response.status);
    return response.status === 204 ? null : await response.json();
  }
  return {
    upsertContact: ({email, profile = {}}) => post("/contacts", {email, profile}),
    recordEvent: ({contact_id, name, external_id, properties = {}}) => {
      if (!uuid.test(contact_id) || !external_id) throw new Error("Contact and stable external ID required");
      return post("/events", {contact_id, name, external_id, properties});
    },
    sendNotification: ({to, notification, variables = {}, idempotencyKey}) => {
      if (!idempotencyKey) throw new Error("Stable idempotency key required");
      return post("/messages", {to, notification_id: notification, variables}, idempotencyKey);
    }
  };
}

// A source ID must be stable across retries. Contact IDs are Flenoq IDs.
export function twentyContact(record) {
  return {email: record.email, profile: {first_name: record.firstName || "",
    last_name: record.lastName || "", external_id: String(record.id)}};
}
