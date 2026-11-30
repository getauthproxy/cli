//! A faithful sample of the OpenAPI document `/api/_manifest` emits, used by the
//! unit tests (mirrors operationId / summary / security / parameters / request
//! body + required list). Kept in `src` so tests share one copy.

use crate::json::{self, Json};

pub fn sample_manifest_str() -> &'static str {
    r#"{
  "openapi": "3.1.0",
  "info": { "title": "AuthProxy Control Plane API", "version": "1.0.0", "x-registry-hash": "deadbeef" },
  "servers": [{ "url": "https://dash.authproxy.app" }],
  "components": { "securitySchemes": { "authproxyOAuth": { "type": "oauth2", "flows": {} } } },
  "paths": {
    "/api/orgs": {
      "get": {
        "operationId": "orgs_list",
        "summary": "List the organizations you are a member of.",
        "description": "List organizations",
        "security": [{ "authproxyOAuth": ["dashboard:read"] }],
        "responses": { "200": { "description": "Success" } }
      }
    },
    "/api/{org}/sites": {
      "get": {
        "operationId": "sites_list",
        "summary": "List the sites in an organization.",
        "security": [{ "authproxyOAuth": ["dashboard:read"] }],
        "parameters": [{ "name": "org", "in": "path", "required": true, "schema": { "type": "string" } }],
        "responses": { "200": { "description": "Success" } }
      },
      "post": {
        "operationId": "sites_create",
        "summary": "Create a site in an organization and bring it live.",
        "security": [{ "authproxyOAuth": ["dashboard:write"] }],
        "parameters": [{ "name": "org", "in": "path", "required": true, "schema": { "type": "string" } }],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "siteType": { "type": "string", "enum": ["web", "mcp", "api"] },
                  "name": { "type": "string" },
                  "slug": { "type": "string" },
                  "backendUrl": { "type": "string" },
                  "allowedProviders": { "type": "array", "items": { "type": "string", "enum": ["google", "github", "microsoft"] } }
                },
                "required": ["name", "slug", "backendUrl"]
              }
            }
          }
        },
        "responses": { "201": { "description": "Success" } }
      }
    },
    "/api/{org}/sites/{slug}/backend": {
      "patch": {
        "operationId": "sites_update_backend",
        "summary": "Point a site at a different backend URL.",
        "security": [{ "authproxyOAuth": ["dashboard:write"] }],
        "parameters": [
          { "name": "org", "in": "path", "required": true, "schema": { "type": "string" } },
          { "name": "slug", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "type": "object", "properties": { "backendUrl": { "type": "string" } }, "required": ["backendUrl"] }
            }
          }
        },
        "responses": { "200": { "description": "Success" } }
      }
    },
    "/api/{org}/sites/{slug}/access-logs": {
      "get": {
        "operationId": "site_access_logs",
        "summary": "Filtered, paginated access-log entries.",
        "security": [{ "authproxyOAuth": ["dashboard:read"] }],
        "parameters": [
          { "name": "org", "in": "path", "required": true, "schema": { "type": "string" } },
          { "name": "slug", "in": "path", "required": true, "schema": { "type": "string" } },
          { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer" } },
          { "name": "offset", "in": "query", "required": false, "schema": { "type": "integer" } },
          { "name": "status", "in": "query", "required": false, "schema": { "type": "string", "enum": ["allowed", "blocked"] } }
        ],
        "responses": { "200": { "description": "Success" } }
      }
    },
    "/api/_manifest": {
      "get": {
        "operationId": "manifest_get",
        "summary": "The OpenAPI 3.1 description of this control-plane API.",
        "security": [{ "authproxyOAuth": ["dashboard:read"] }],
        "responses": { "200": { "description": "Success" } }
      }
    }
  }
}"#
}

pub fn sample_manifest() -> Json {
    json::parse(sample_manifest_str()).expect("sample manifest parses")
}
