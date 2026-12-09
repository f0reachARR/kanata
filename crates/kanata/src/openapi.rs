//! The OpenAPI description of the admin API.
//!
//! Request and response types are generated from the code (the same way as the configuration's
//! JSON Schema); the paths are listed here. `docs/openapi.json` is kept equal to [`document`] by a
//! test.

use schemars::generate::SchemaSettings;
use serde_json::{Map, Value, json};

use crate::admin::{EvalInput, RegisterInput, ResourceKind, RollbackInput, ValidateInput};
use crate::state::CommitResult;
use kanata_policy::{Config, Report};

fn schema_ref(name: &str) -> Value {
    json!({ "$ref": format!("#/components/schemas/{name}") })
}

fn json_body(schema: Value) -> Value {
    json!({ "content": { "application/json": { "schema": schema } } })
}

fn ok(description: &str, schema: Value) -> Value {
    let mut r = json_body(schema);
    r["description"] = description.into();
    r
}

fn error(description: &str) -> Value {
    ok(description, schema_ref("Error"))
}

fn object(description: &str) -> Value {
    json!({ "type": "object", "description": description })
}

fn param(name: &str, location: &str, description: &str, schema: Value) -> Value {
    json!({
        "name": name,
        "in": location,
        "required": location == "path",
        "description": description,
        "schema": schema,
    })
}

/// The responses every change shares.
fn change_responses() -> Value {
    json!({
        "200": {
            "description": "Applied, or validated with `dry_run`.",
            "headers": { "ETag": { "$ref": "#/components/headers/ETag" } },
            "content": { "application/json": { "schema": schema_ref("CommitResult") } },
        },
        "409": error("Static mode: change the configuration file instead; or, for one resource, the stored configuration cannot be read."),
        "412": error("If-Match does not match the current generation."),
        "422": ok("Validation found errors; nothing changed.", schema_ref("Report")),
        "503": error("The store is not available."),
    })
}

fn change_parameters() -> Vec<Value> {
    vec![
        json!({ "$ref": "#/components/parameters/IfMatch" }),
        json!({ "$ref": "#/components/parameters/DryRun" }),
    ]
}

/// The OpenAPI 3.1 document.
pub fn document() -> Value {
    let mut settings = SchemaSettings::draft2020_12();
    settings.definitions_path = "/components/schemas".into();
    let mut generator = settings.into_generator();
    let mut schemas = Map::new();
    let mut add = |name: &str, schema: schemars::Schema| {
        schemas.insert(name.to_string(), schema.to_value());
    };
    add("Config", generator.subschema_for::<Config>());
    add("Report", generator.subschema_for::<Report>());
    add("CommitResult", generator.subschema_for::<CommitResult>());
    add("ValidateInput", generator.subschema_for::<ValidateInput>());
    add("EvalInput", generator.subschema_for::<EvalInput>());
    add("RegisterInput", generator.subschema_for::<RegisterInput>());
    add("RollbackInput", generator.subschema_for::<RollbackInput>());
    // `subschema_for` returns references for named types; keep the definitions themselves.
    schemas.retain(|_, v| v.get("$ref").is_none());
    for (name, schema) in generator.take_definitions(true) {
        schemas.insert(name, schema);
    }
    schemas.insert(
        "Error".into(),
        json!({
            "type": "object",
            "properties": { "error": { "type": "string" } },
            "required": ["error"],
        }),
    );
    let kinds = json!({ "type": "string", "enum": crate::admin::ResourceKind::ALL });
    let mut paths = Map::new();
    let mut path = |p: &str, item: Value| {
        paths.insert(p.to_string(), item);
    };
    path(
        "/v1/capabilities",
        json!({ "get": {
            "summary": "API versions and features this proxy understands",
            "responses": { "200": ok("Capabilities.", object("`api_versions`, `features`, `mode`, `version`, ...")) },
        }}),
    );
    path(
        "/v1/config",
        json!({
            "get": {
                "summary": "The whole configuration",
                "responses": {
                    "200": {
                        "description": "The configuration in effect; while it cannot be used, the stored one.",
                        "headers": { "ETag": { "$ref": "#/components/headers/ETag" } },
                        "content": { "application/json": { "schema": schema_ref("Config") } },
                    },
                    "409": error("The stored configuration cannot be read; replace it or roll back."),
                },
            },
            "put": {
                "summary": "Replace the whole configuration",
                "parameters": change_parameters(),
                "requestBody": json_body(schema_ref("Config")),
                "responses": change_responses(),
            },
        }),
    );
    path(
        "/v1/schema",
        json!({ "get": {
            "summary": "The JSON Schema of the configuration",
            "responses": { "200": ok("JSON Schema (draft 2020-12).", object("A JSON Schema")) },
        }}),
    );
    path(
        "/v1/openapi.json",
        json!({ "get": {
            "summary": "This document",
            "responses": { "200": ok("OpenAPI 3.1.", object("An OpenAPI document")) },
        }}),
    );
    // `GET /v1/secrets` is the secrets' state; the secret resources are in `/v1/config` and
    // `/v1/secrets/{name}`.
    let listed: Vec<ResourceKind> = ResourceKind::ALL
        .iter()
        .copied()
        .filter(|k| *k != ResourceKind::Secrets)
        .collect();
    let listed_kinds = json!({ "type": "string", "enum": listed });
    path(
        "/v1/{kind}",
        json!({
            "parameters": [param("kind", "path", "The resource kind (`secrets` is listed by `GET /v1/config`).", listed_kinds)],
            "get": {
                "summary": "All resources of a kind",
                "description": "An object by name, or an array for `clients`. `GET /v1/secrets` returns the secrets' state instead.",
                "responses": {
                    "200": ok("The resources.", json!({})),
                    "404": error("No such kind."),
                },
            },
        }),
    );
    path(
        "/v1/{kind}/{name}",
        json!({
            "parameters": [
                param("kind", "path", "The resource kind.", kinds),
                param("name", "path", "The resource name.", json!({ "type": "string" })),
            ],
            "get": {
                "summary": "One resource",
                "responses": {
                    "200": {
                        "description": "The resource (as in the configuration).",
                        "headers": { "ETag": { "$ref": "#/components/headers/ETag" } },
                        "content": { "application/json": { "schema": {} } },
                    },
                    "404": error("No such resource."),
                },
            },
            "put": {
                "summary": "Create or replace one resource",
                "description": "The body is the resource as in the configuration (for example `#/components/schemas/Ruleset`).",
                "parameters": change_parameters(),
                "requestBody": json_body(json!({})),
                "responses": change_responses(),
            },
            "delete": {
                "summary": "Delete one resource",
                "parameters": change_parameters(),
                "responses": change_responses(),
            },
        }),
    );
    path(
        "/v1/validate",
        json!({ "post": {
            "summary": "Validate a configuration or one change without applying it",
            "requestBody": json_body(schema_ref("ValidateInput")),
            "responses": {
                "200": ok("No errors.", object("`errors`, `warnings`, `affected_clients` and `reach_growth`")),
                "422": ok("Errors.", object("`errors`, `warnings`, `affected_clients` and `reach_growth`")),
            },
        }}),
    );
    path(
        "/v1/evaluate",
        json!({ "post": {
            "summary": "What would happen to a request (no secret is fetched)",
            "description": "A request log line is accepted as is.",
            "requestBody": json_body(schema_ref("EvalInput")),
            "responses": {
                "200": ok("The decision.", object("`decision`, `reason`, `rule`, `connection`, `stripped_headers`, `candidates`, `plan`, ...")),
                "404": error("No such client."),
            },
        }}),
    );
    path(
        "/v1/clients/{name}/effective",
        json!({
            "parameters": [param("name", "path", "The client (or `~<address>`).", json!({ "type": "string" }))],
            "get": {
                "summary": "The rules in effect for a client",
                "responses": {
                    "200": ok("Rules with their origin and `ineffective`.", object("`client`, `generation`, `effective`")),
                    "404": error("No such client."),
                },
            },
        }),
    );
    path(
        "/v1/assertion-keys",
        json!({ "get": {
            "summary": "The public keys route targets verify assertions with",
            "responses": { "200": ok("A JWKS (Ed25519 keys).", object("`keys`")) },
        }}),
    );
    path(
        "/v1/clients/{name}/reach",
        json!({
            "parameters": [param("name", "path", "The client (or `~<address>`).", json!({ "type": "string" }))],
            "get": {
                "summary": "Where each of the client's secrets may be written, and its routes",
                "responses": {
                    "200": ok("The reach.", object("`client`, `generation`, `reach` (`secrets`, `routes`)")),
                    "404": error("No such client."),
                },
            },
        }),
    );
    path(
        "/v1/placeholders",
        json!({
            "get": {
                "summary": "Issued placeholders with the slots' hints",
                "parameters": [param("client", "query", "Only this client (issuing its missing placeholders).", json!({ "type": "string" }))],
                "responses": { "200": ok("Placeholders.", object("`placeholders`")) },
            },
            "post": {
                "summary": "Register an already issued placeholder",
                "requestBody": json_body(schema_ref("RegisterInput")),
                "responses": {
                    "200": ok("Registered.", object("`registered`")),
                    "404": error("No such client or slot."),
                    "409": error("The client has expired, another value is registered, or the value is used."),
                    "422": error("The value does not fit the slot, or `field` is not empty."),
                    "503": error("The store is not available."),
                },
            },
        }),
    );
    path(
        "/v1/secrets",
        json!({ "get": {
            "summary": "The state of secrets and sources (never values)",
            "responses": { "200": ok("States.", object("`secrets` and `sources`")) },
        }}),
    );
    path(
        "/v1/secrets/{name}/refresh",
        json!({
            "parameters": [param("name", "path", "The secret.", json!({ "type": "string" }))],
            "post": {
                "summary": "Drop the cached value on every proxy sharing the store",
                "responses": {
                    "200": ok("Requested.", object("`refreshed`, `sequence`")),
                    "404": error("No such secret."),
                },
            },
        }),
    );
    path(
        "/v1/logs",
        json!({ "get": {
            "summary": "Recent request records",
            "parameters": [
                param("client", "query", "Only this client.", json!({ "type": "string" })),
                param("decision", "query", "Only this decision (`allowed`, `blocked`, ...).", json!({ "type": "string" })),
                param("limit", "query", "How many recent records.", json!({ "type": "integer", "default": 100 })),
                param("follow", "query", "Keep streaming new records.", json!({ "type": "boolean", "default": false })),
            ],
            "responses": { "200": {
                "description": "JSON Lines.",
                "content": { "application/x-ndjson": { "schema": { "type": "string" } } },
            }},
        }}),
    );
    path(
        "/v1/denials",
        json!({ "get": {
            "summary": "Refused requests and connections kept in the store, after a cursor",
            "parameters": [
                param("after", "query", "Records numbered after this one.", json!({ "type": "integer", "default": 0 })),
                param("limit", "query", "At most this many (1 to 1000).", json!({ "type": "integer", "default": 100 })),
                param("wait", "query", "Seconds to wait for a record when there is none yet (at most 60).", json!({ "type": "integer", "default": 0 })),
            ],
            "responses": {
                "200": ok("Records, oldest first.", object("`store`, `oldest`, `next`, `records` (`seq`, `at_ms`, `client`, `record`)")),
                "404": error("Denials are not kept (`log.denials = 0`)."),
            },
        }}),
    );
    path(
        "/v1/history",
        json!({ "get": {
            "summary": "Past generations",
            "parameters": [param("limit", "query", "How many.", json!({ "type": "integer", "default": 20 }))],
            "responses": { "200": ok("History.", object("`history`")) },
        }}),
    );
    path(
        "/v1/history/{generation}",
        json!({
            "parameters": [param("generation", "path", "A generation.", json!({ "type": "integer" }))],
            "get": {
                "summary": "A past configuration, while kept",
                "responses": {
                    "200": ok("The configuration.", schema_ref("Config")),
                    "404": error("Not kept."),
                },
            },
        }),
    );
    path(
        "/v1/rollback",
        json!({ "post": {
            "summary": "Apply a past configuration as a new generation",
            "parameters": change_parameters(),
            "requestBody": json_body(schema_ref("RollbackInput")),
            "responses": change_responses(),
        }}),
    );
    path(
        "/v1/nodes",
        json!({ "get": {
            "summary": "The generation each proxy sharing the store applied",
            "responses": { "200": ok("Nodes.", object("`generation`, `nodes`")) },
        }}),
    );
    for (p, summary) in [
        ("/healthz", "Alive"),
        (
            "/readyz",
            "Ready: the configuration is usable and the listeners are up",
        ),
        ("/metrics", "Prometheus metrics"),
    ] {
        path(
            p,
            json!({ "get": {
                "summary": summary,
                "responses": {
                    "200": { "description": summary, "content": { "text/plain": { "schema": { "type": "string" } } } },
                    "503": { "description": "Not ready." },
                },
            }}),
        );
    }
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "kanata admin API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Served on a Unix socket (mode 600) and optionally over mutual TLS. See docs/api.md.",
        },
        "paths": paths,
        "components": {
            "schemas": schemas,
            "parameters": {
                "IfMatch": {
                    "name": "If-Match",
                    "in": "header",
                    "required": false,
                    "description": "The generation the change is made against (`\"12\"`).",
                    "schema": { "type": "string" },
                },
                "DryRun": {
                    "name": "dry_run",
                    "in": "query",
                    "required": false,
                    "description": "Validate and list the affected clients without applying.",
                    "schema": { "type": "boolean", "default": false },
                },
            },
            "headers": {
                "ETag": {
                    "description": "The generation of the configuration (`\"12\"`).",
                    "schema": { "type": "string" },
                },
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every reference points at a component.
    #[test]
    fn references_resolve() {
        let doc = document();
        let text = doc.to_string();
        for part in text.split("\"$ref\":\"").skip(1) {
            let target = part.split('"').next().unwrap();
            let pointer = target.trim_start_matches('#');
            assert!(doc.pointer(pointer).is_some(), "dangling {target}");
        }
        assert!(doc["components"]["schemas"]["Ruleset"].is_object());
    }

    /// The published document matches the code (`kanata openapi > docs/openapi.json`).
    #[test]
    fn published_document_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/openapi.json");
        let published: Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(
            published,
            document(),
            "run `cargo run -p kanata -- openapi > docs/openapi.json`"
        );
    }
}
