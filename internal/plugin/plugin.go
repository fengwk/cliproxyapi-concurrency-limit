// Package plugin implements the cliproxyapi-concurrency-limit native plugin.
//
// The plugin enforces per-credential in-flight concurrency limits through the
// after-auth request interceptor and the request lifecycle completion hook. It
// never selects credentials, never reads request bodies, and never touches
// unconfigured credentials.
package plugin

import (
	"fmt"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// PluginID is the host-local plugin identifier and the resource route prefix.
// The host derives it from the plugin library filename.
const PluginID = "cliproxyapi-concurrency-limit"

// PluginName is the human-readable plugin name shown by the host store, the
// registration metadata and the management menu.
const PluginName = "Concurrency limit"

// GitHubRepository is the project repository reported in plugin metadata.
const GitHubRepository = "https://github.com/fengwk/cliproxyapi-concurrency-limit"

// Version is overridden at build time through -ldflags.
var Version = "0.1.1"

// minimumHostSchema is the oldest host plugin schema this plugin supports.
// CLIProxyAPI v8.0.80 reports schema 10 and implements credential-scoped
// termination (added in v8.0.80) together with body omission (schema 7+).
const minimumHostSchema uint32 = 10

// Metadata returns the plugin registration metadata.
func Metadata() pluginapi.Metadata {
	return pluginapi.Metadata{
		Name:             PluginName,
		Version:          Version,
		Author:           "fengwk",
		GitHubRepository: GitHubRepository,
		ConfigFields: []pluginapi.ConfigField{
			{
				Name:        "default",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Default per-auth limits as {admission, sticky} or an integer admission-only value. 0 means unlimited.",
			},
			{
				Name:        "providers",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Per-provider limits keyed by HostAuthFileEntry.Provider. Values are {admission, sticky} or an integer.",
			},
			{
				Name:        "auths",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Per-auth overrides keyed by selected_auth_id. Values are {admission, sticky} or an integer.",
			},
			{
				Name:        "warm_window",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "How long a successful session keeps its warm credential binding (default 5m).",
			},
			{
				Name:        "retry_after",
				Type:        pluginapi.ConfigFieldTypeInteger,
				Description: "Retry-After header value in seconds sent with a 429 refusal (default 1).",
			},
			{
				Name:        "max_lease_age",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Maximum lease age before the reaper reclaims a slot (default 2h).",
			},
		},
	}
}

type registration struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  map[string]bool    `json:"capabilities"`
}

// registrationResponse negotiates the wire schema with the host. Older hosts
// that still understand credential-scoped termination and body omission are
// answered with their own schema so the plugin keeps working with the minimum
// supported CLIProxyAPI v8.0.80 while pinning the SDK to the tested release.
func registrationResponse(hostSchema uint32) (registration, error) {
	if hostSchema != 0 && hostSchema < minimumHostSchema {
		return registration{}, fmt.Errorf("host plugin schema v%d is unsupported; requires v%d (CLIProxyAPI v8.0.80 or newer)", hostSchema, minimumHostSchema)
	}
	schema := pluginabi.SchemaVersion
	if hostSchema != 0 && hostSchema < schema {
		schema = hostSchema
	}
	caps := map[string]bool{
		"request_interceptor":      true,
		"request_lifecycle_plugin": true,
		"management_api":           true,
	}
	if schema >= pluginabi.SchemaVersionRequestInterceptorOmitBody {
		caps["request_interceptor_omit_body_before"] = true
		caps["request_interceptor_omit_body_after"] = true
	}
	return registration{
		SchemaVersion: schema,
		Metadata:      Metadata(),
		Capabilities:  caps,
	}, nil
}
