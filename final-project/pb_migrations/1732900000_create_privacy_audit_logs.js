/// PocketBase migration for AI Privacy Proxy zero-PII audit logs (matches SQLite fallback schema).
migrate((app) => {
  const collection = new Collection({
    name: "privacy_audit_logs",
    type: "base",
    fields: [
      { name: "request_id", type: "text", required: true },
      { name: "session_id", type: "text", required: true },
      { name: "principal_id", type: "text", required: true },
      { name: "timestamp_utc", type: "text", required: true },
      { name: "upstream_model", type: "text", required: true },
      { name: "entities_detected", type: "number", required: true },
      { name: "entities_restored", type: "number", required: true },
      { name: "entity_type_counts", type: "json", required: true },
      { name: "entity_hmac_digests", type: "json", required: true },
      { name: "sanitized_prompt_sha256", type: "text", required: true },
      { name: "latency_tokenize_ms", type: "number", required: true },
      { name: "latency_upstream_ms", type: "number", required: true },
      { name: "latency_detokenize_ms", type: "number", required: true },
      { name: "status", type: "text", required: true },
      { name: "backend", type: "text", required: true }
    ]
  });
  return app.save(collection);
}, (app) => {
  const collection = app.findCollectionByNameOrId("privacy_audit_logs");
  return app.delete(collection);
});
