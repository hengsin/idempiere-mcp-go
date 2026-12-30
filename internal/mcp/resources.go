package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"

	"github.com/hengsin/idempiere-mcp-go/internal/rest"
)

var resourceList = []Resource{
	{URI: "idempiere://metadata/models", Name: "List All Models"},
	{URI: "idempiere://metadata/processes", Name: "List All Processes"},
}

func readResource(ctx context.Context, uri, token string, client *rest.Client) (map[string]any, error) {
	switch uri {
	case "idempiere://metadata/models":
		raw, err := client.Get(ctx, "/models", token)
		if err != nil {
			return nil, err
		}
		return wrapResourceContent(uri, raw), nil
	case "idempiere://metadata/processes":
		raw, err := client.Get(ctx, "/processes?$filter="+url.QueryEscape("IsActive eq true"), token)
		if err != nil {
			return nil, err
		}
		return wrapResourceContent(uri, raw), nil
	default:
		return nil, ErrResourceNotFound
	}
}

// ErrResourceNotFound is returned when resources/read targets an unknown URI.
var ErrResourceNotFound = errors.New("resource not found")

func wrapResourceContent(uri string, raw json.RawMessage) map[string]any {
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		pretty.Reset()
		pretty.Write(raw)
	}
	return map[string]any{
		"contents": []map[string]any{
			{
				"uri":      uri,
				"mimeType": "application/json",
				"text":     pretty.String(),
			},
		},
		"ttlMs":      int64(300000),
		"cacheScope": "private",
	}
}
