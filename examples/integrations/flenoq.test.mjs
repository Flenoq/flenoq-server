import {test, expect} from "bun:test";
import {createFlenoq, twentyContact} from "./flenoq.mjs";
const tenant="11111111-1111-1111-1111-111111111111";
const workspace="22222222-2222-2222-2222-222222222222";
const contact="33333333-3333-3333-3333-333333333333";
test("maps CRM records and calls scoped endpoints with retry keys", async () => {
  const calls=[];
  const fetcher=async (url, opts) => {calls.push({url,opts});return new Response('{"id":"ok"}',{status:200});};
  const api=createFlenoq({url:"https://mail.example.test",tenant,workspace,token:"test-only",fetcher});
  await api.upsertContact(twentyContact({id:"crm-1",email:"a@example.test",firstName:"A"}));
  await api.recordEvent({contact_id:contact,name:"purchase",external_id:"twenty:order-1"});
  await api.sendNotification({to:"a@example.test",notification:"welcome",idempotencyKey:"zapier:run-1"});
  expect(calls.map(x=>new URL(x.url).pathname.split("/").at(-1))).toEqual(["contacts","events","messages"]);
  expect(JSON.parse(calls[0].opts.body).profile.external_id).toBe("crm-1");
  expect(calls[1].opts.headers.Authorization).toBe("Bearer test-only");
  expect(calls[2].opts.headers["Idempotency-Key"]).toBe("zapier:run-1");
  expect(JSON.parse(calls[2].opts.body).notification_id).toBe("welcome");
  expect(calls[0].opts.redirect).toBe("error");
});
test("classifies recoverable errors without exposing response bodies", async () => {
  const api=createFlenoq({url:"https://mail.example.test",tenant,workspace,token:"secret",
    fetcher:async()=>new Response("secret",{status:429})});
  try { await api.upsertContact({email:"a@example.test"}); throw Error("expected failure"); }
  catch (error) {
    expect(error.status).toBe(429);
    expect(error.retryable).toBe(true);
    expect(error.message).toBe("Flenoq HTTP 429");
  }
});
test("rejects unsafe configuration and redacts errors", async () => {
  expect(()=>createFlenoq({url:"http://example.test",tenant,workspace,token:"secret"})).toThrow();
  const api=createFlenoq({url:"https://mail.example.test",tenant,workspace,token:"secret",
    fetcher:async()=>new Response("secret",{status:403})});
  await expect(api.upsertContact({email:"a@example.test"})).rejects.toThrow("Flenoq HTTP 403");
  expect(()=>api.recordEvent({contact_id:"bad",external_id:"1"})).toThrow();
});
