package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"github.com/hengsin/idempiere-mcp-go/internal/rest"
)

type toolFunc func(ctx context.Context, args map[string]any, token string, client *rest.Client, allowLocalFiles bool) (map[string]any, error)

func buildToolHandlers() map[string]toolFunc {
	return map[string]toolFunc{
		// --- Models (14) ---
		"idempiere_model_search_records": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			model, err := requireString(args, "model")
			if err != nil {
				return nil, err
			}
			limit := argInt(args, "limit", 10)
			if limit < 0 {
				limit = 10
			}
			offset := argInt(args, "offset", 0)
			if offset < 0 {
				offset = 0
			}
			params := [][2]string{
				{"$top", strconv.Itoa(limit)},
				{"$skip", strconv.Itoa(offset)},
			}
			if f := argString(args, "filter"); f != "" {
				params = append(params, [2]string{"$filter", f})
			}
			return callJSONGet(ctx, c, "/models/"+escapePath(model)+"?"+buildODataQuery(params), token)
		},
		"idempiere_model_get_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			model, err := requireString(args, "model")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/models/"+escapePath(model)+"/"+escapePath(id), token)
		},
		"idempiere_model_create_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			model, err := requireString(args, "model")
			if err != nil {
				return nil, err
			}
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			return callJSONPost(ctx, c, "/models/"+escapePath(model), data, token, extractMigrationHeaders(args))
		},
		"idempiere_model_update_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			model, err := requireString(args, "model")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			return callJSONPut(ctx, c, "/models/"+escapePath(model)+"/"+escapePath(id), data, token, extractMigrationHeaders(args))
		},
		"idempiere_model_delete_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			return callJSONDelete(ctx, c, "/models/"+escapePath(table)+"/"+escapePath(rid), token, extractMigrationHeaders(args))
		},
		"idempiere_model_get_record_property": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			col, err := requireString(args, "columnName")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/models/"+escapePath(table)+"/"+escapePath(rid)+"/"+escapePath(col), token)
		},
		"idempiere_model_get_record_attachments": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/models/"+escapePath(table)+"/"+escapePath(rid)+"/attachments", token)
		},
		"idempiere_model_add_record_attachment": func(ctx context.Context, args map[string]any, token string, c *rest.Client, allowLocal bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			payload, err := resolveAttachmentPayload(args, allowLocal)
			if err != nil {
				return nil, err
			}
			return callJSONPost(ctx, c, "/models/"+escapePath(table)+"/"+escapePath(rid)+"/attachments", payload, token, nil)
		},
		"idempiere_model_delete_record_attachment": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			return callJSONDelete(ctx, c, "/models/"+escapePath(table)+"/"+escapePath(rid)+"/attachments", token, nil)
		},
		"idempiere_model_get_record_attachments_zip": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			return callBinaryGet(ctx, c, "/models/"+escapePath(table)+"/"+escapePath(rid)+"/attachments/zip", token, "application/zip")
		},
		"idempiere_model_get_record_attachment_by_name": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			fn, err := requireString(args, "fileName")
			if err != nil {
				return nil, err
			}
			return callBinaryGet(ctx, c, "/models/"+escapePath(table)+"/"+escapePath(rid)+"/attachments/"+escapePath(fn), token, "application/octet-stream")
		},
		"idempiere_model_print_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/models/"+escapePath(table)+"/"+escapePath(rid)+"/print", token)
		},
		"idempiere_model_list_models": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			path := "/models"
			if f := argString(args, "filter"); f != "" {
				path += "?$filter=" + url.QueryEscape(f)
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_model_get_yaml": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			table, err := requireString(args, "tableName")
			if err != nil {
				return nil, err
			}
			yml, err := c.GetYAML(ctx, "/models/"+escapePath(table)+"/yaml", token)
			if err != nil {
				return nil, err
			}
			return wrapYAMLResource("idempiere://models/"+table+"/yaml", yml), nil
		},

		// --- Processes & Reports (2) ---
		"idempiere_process_get_info": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			pv, err := requireString(args, "process_value")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/processes/"+escapePath(Slugify(pv)), token)
		},
		"idempiere_process_run": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			pv, err := requireString(args, "process_value")
			if err != nil {
				return nil, err
			}
			payload := map[string]any{}
			if params, ok := argObject(args, "parameters"); ok {
				for k, v := range params {
					payload[k] = v
				}
			}
			if rid, exists := args["record_id"]; exists && rid != nil {
				payload["record-id"] = rid
			}
			return callJSONPost(ctx, c, "/processes/"+escapePath(Slugify(pv)), payload, token, extractMigrationHeaders(args))
		},

		// --- Server Jobs (6) ---
		"idempiere_server_job_list_jobs": func(ctx context.Context, _ map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			return callJSONGet(ctx, c, "/servers", token)
		},
		"idempiere_server_job_get": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			sid, err := requireString(args, "server_id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/servers/"+escapePath(sid), token)
		},
		"idempiere_server_job_get_logs": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			sid, err := requireString(args, "server_id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/servers/"+escapePath(sid)+"/logs", token)
		},
		"idempiere_server_job_toggle_state": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			sid, err := requireString(args, "server_id")
			if err != nil {
				return nil, err
			}
			return callJSONPost(ctx, c, "/servers/"+escapePath(sid)+"/state", map[string]any{}, token, nil)
		},
		"idempiere_server_job_run": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			sid, err := requireString(args, "server_id")
			if err != nil {
				return nil, err
			}
			return callJSONPost(ctx, c, "/servers/"+escapePath(sid)+"/run", map[string]any{}, token, nil)
		},
		"idempiere_server_job_reload_jobs": func(ctx context.Context, _ map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			return callJSONPost(ctx, c, "/servers/reload", map[string]any{}, token, nil)
		},

		// --- Schedulers (3) ---
		"idempiere_scheduler_get_details": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			sid, err := requireString(args, "scheduler_id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/servers/schedulers/"+escapePath(sid), token)
		},
		"idempiere_scheduler_create_job": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			sid, err := requireString(args, "scheduler_id")
			if err != nil {
				return nil, err
			}
			return callJSONPost(ctx, c, "/servers/schedulers/"+escapePath(sid), map[string]any{}, token, nil)
		},
		"idempiere_scheduler_delete_job": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			sid, err := requireString(args, "scheduler_id")
			if err != nil {
				return nil, err
			}
			return callJSONDelete(ctx, c, "/servers/schedulers/"+escapePath(sid), token, nil)
		},

		// --- Windows & Tabs (12) ---
		"idempiere_window_list_windows": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			path := "/windows"
			if f := argString(args, "filter"); f != "" {
				path += "?$filter=" + url.QueryEscape(f)
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_window_get_tabs": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/windows/"+escapePath(Slugify(wn))+"/tabs", token)
		},
		"idempiere_window_get_tab_fields": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			tn, err := requireString(args, "tab_name")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/windows/"+escapePath(Slugify(wn))+"/tabs/"+escapePath(Slugify(tn))+"/fields", token)
		},
		"idempiere_window_get_records": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			pageNo := argInt(args, "page_no", 0)
			if pageNo < 0 {
				pageNo = 0
			}
			params := [][2]string{
				{"$page_no", strconv.Itoa(pageNo)},
			}
			if f := argString(args, "filter"); f != "" {
				params = append(params, [2]string{"$filter", f})
			}
			if sc := argString(args, "sort_column"); sc != "" {
				params = append(params, [2]string{"$sort_column", sc})
			}
			return callJSONGet(ctx, c, "/windows/"+escapePath(Slugify(wn))+"?"+buildODataQuery(params), token)
		},
		"idempiere_window_create_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			save := argBool(args, "save", true)
			path := fmt.Sprintf("/windows/%s?$save=%t", escapePath(Slugify(wn)), save)
			return callJSONPost(ctx, c, path, data, token, extractMigrationHeaders(args))
		},
		"idempiere_window_get_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			path := "/windows/" + escapePath(Slugify(wn)) + "/" + escapePath(rid)
			if exp := argString(args, "expand"); exp != "" {
				path += "?$expand=" + url.QueryEscape(exp)
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_window_print_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/windows/"+escapePath(Slugify(wn))+"/"+escapePath(rid)+"/print", token)
		},
		"idempiere_window_get_tab_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			tn, err := requireString(args, "tab_name")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/windows/"+escapePath(Slugify(wn))+"/tabs/"+escapePath(Slugify(tn))+"/"+escapePath(rid), token)
		},
		"idempiere_window_update_tab_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			tn, err := requireString(args, "tab_name")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			save := argBool(args, "save", true)
			path := fmt.Sprintf("/windows/%s/tabs/%s/%s?$save=%t", escapePath(Slugify(wn)), escapePath(Slugify(tn)), escapePath(rid), save)
			return callJSONPut(ctx, c, path, data, token, extractMigrationHeaders(args))
		},
		"idempiere_window_delete_tab_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			tn, err := requireString(args, "tab_name")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			path := "/windows/" + escapePath(Slugify(wn)) + "/tabs/" + escapePath(Slugify(tn)) + "/" + escapePath(rid)
			return callJSONDelete(ctx, c, path, token, extractMigrationHeaders(args))
		},
		"idempiere_window_get_child_tab_records": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			tn, err := requireString(args, "tab_name")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			ctn, err := requireString(args, "child_tab_name")
			if err != nil {
				return nil, err
			}
			path := "/windows/" + escapePath(Slugify(wn)) + "/tabs/" + escapePath(Slugify(tn)) + "/" + escapePath(rid) + "/" + escapePath(Slugify(ctn))
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_window_create_child_tab_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			wn, err := requireString(args, "window_name")
			if err != nil {
				return nil, err
			}
			tn, err := requireString(args, "tab_name")
			if err != nil {
				return nil, err
			}
			rid, err := requireString(args, "record_id")
			if err != nil {
				return nil, err
			}
			ctn, err := requireString(args, "child_tab_name")
			if err != nil {
				return nil, err
			}
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			save := argBool(args, "save", true)
			path := fmt.Sprintf("/windows/%s/tabs/%s/%s/%s?$save=%t", escapePath(Slugify(wn)), escapePath(Slugify(tn)), escapePath(rid), escapePath(Slugify(ctn)), save)
			return callJSONPost(ctx, c, path, data, token, extractMigrationHeaders(args))
		},

		// --- Views (14) ---
		"idempiere_view_list_views": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			path := "/views"
			if f := argString(args, "filter"); f != "" {
				path += "?$filter=" + url.QueryEscape(f)
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_view_get_yaml": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			slug := Slugify(vn)
			yml, err := c.GetYAML(ctx, "/views/"+escapePath(slug)+"/yaml", token)
			if err != nil {
				return nil, err
			}
			return wrapYAMLResource("idempiere://views/"+slug+"/yaml", yml), nil
		},
		"idempiere_view_search_records": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			limit := argInt(args, "limit", 10)
			if limit < 0 {
				limit = 10
			}
			offset := argInt(args, "offset", 0)
			if offset < 0 {
				offset = 0
			}
			params := [][2]string{
				{"$top", strconv.Itoa(limit)},
				{"$skip", strconv.Itoa(offset)},
			}
			if f := argString(args, "filter"); f != "" {
				params = append(params, [2]string{"$filter", f})
			}
			if sc := argString(args, "sort_column"); sc != "" {
				params = append(params, [2]string{"$orderby", sc})
			}
			return callJSONGet(ctx, c, "/views/"+escapePath(Slugify(vn))+"?"+buildODataQuery(params), token)
		},
		"idempiere_view_create_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			return callJSONPost(ctx, c, "/views/"+escapePath(Slugify(vn)), data, token, nil)
		},
		"idempiere_view_get_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id), token)
		},
		"idempiere_view_update_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			return callJSONPut(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id), data, token, nil)
		},
		"idempiere_view_delete_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONDelete(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id), token, nil)
		},
		"idempiere_view_get_record_property": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			col, err := requireString(args, "columnName")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id)+"/"+escapePath(col), token)
		},
		"idempiere_view_get_record_attachments": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id)+"/attachments", token)
		},
		"idempiere_view_add_record_attachment": func(ctx context.Context, args map[string]any, token string, c *rest.Client, allowLocal bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			payload, err := resolveAttachmentPayload(args, allowLocal)
			if err != nil {
				return nil, err
			}
			return callJSONPost(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id)+"/attachments", payload, token, nil)
		},
		"idempiere_view_delete_record_attachments": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONDelete(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id)+"/attachments", token, nil)
		},
		"idempiere_view_get_record_attachments_zip": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callBinaryGet(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id)+"/attachments/zip", token, "application/zip")
		},
		"idempiere_view_get_record_attachment_by_name": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			fn, err := requireString(args, "fileName")
			if err != nil {
				return nil, err
			}
			return callBinaryGet(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id)+"/attachments/"+escapePath(fn), token, "application/octet-stream")
		},
		"idempiere_view_print_record": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			vn, err := requireString(args, "viewName")
			if err != nil {
				return nil, err
			}
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/views/"+escapePath(Slugify(vn))+"/"+escapePath(id)+"/print", token)
		},

		// --- References (1) ---
		"idempiere_reference_get": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/reference/"+escapePath(id), token)
		},

		// --- Caches (2) ---
		"idempiere_cache_list_caches": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			q := url.Values{}
			if t := argString(args, "table_name"); t != "" {
				q.Set("table_name", t)
			}
			if n := argString(args, "name"); n != "" {
				q.Set("name", n)
			}
			path := "/caches"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_cache_reset": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			path := "/caches"
			if v, ok := args["record_id"]; ok && v != nil {
				path += "?record_id=" + strconv.Itoa(argInt(args, "record_id", 0))
			}
			return callJSONDelete(ctx, c, path, token, nil)
		},

		// --- Server Nodes & Logs (6) ---
		"idempiere_node_list_nodes": func(ctx context.Context, _ map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			return callJSONGet(ctx, c, "/nodes", token)
		},
		"idempiere_node_get": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/nodes/"+escapePath(id), token)
		},
		"idempiere_node_get_logs": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/nodes/"+escapePath(id)+"/logs", token)
		},
		"idempiere_node_delete_log": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONDelete(ctx, c, "/nodes/"+escapePath(id)+"/logs", token, nil)
		},
		"idempiere_node_get_log_file": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			fn, err := requireString(args, "fileName")
			if err != nil {
				return nil, err
			}
			return callBinaryGet(ctx, c, "/nodes/"+escapePath(id)+"/logs/"+escapePath(fn), token, "application/octet-stream")
		},
		"idempiere_node_rotate_log": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONPost(ctx, c, "/nodes/"+escapePath(id)+"/logs/rotate", map[string]any{}, token, nil)
		},

		// --- Info Windows (5) ---
		"idempiere_info_list_info_windows": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			path := "/infos"
			if f := argString(args, "filter"); f != "" {
				path += "?$filter=" + url.QueryEscape(f)
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_info_get_info_window_data": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			slug, err := requireString(args, "infoSlug")
			if err != nil {
				return nil, err
			}
			pageNo := argInt(args, "page_no", 0)
			if pageNo < 0 {
				pageNo = 0
			}
			params := [][2]string{
				{"$page_no", strconv.Itoa(pageNo)},
			}
			if p := argString(args, "parameters"); p != "" {
				params = append(params, [2]string{"$parameters", p})
			}
			if w := argString(args, "where_clause"); w != "" {
				params = append(params, [2]string{"$where_clause", w})
			}
			if o := argString(args, "order_by"); o != "" {
				params = append(params, [2]string{"$orderby", o})
			}
			return callJSONGet(ctx, c, "/infos/"+escapePath(Slugify(slug))+"?"+buildODataQuery(params), token)
		},
		"idempiere_info_get_info_window_columns": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			slug, err := requireString(args, "infoSlug")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/infos/"+escapePath(Slugify(slug))+"/columns", token)
		},
		"idempiere_info_get_info_window_processes": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			slug, err := requireString(args, "infoSlug")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/infos/"+escapePath(Slugify(slug))+"/processes", token)
		},
		"idempiere_info_get_info_window_related_infos": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			slug, err := requireString(args, "infoSlug")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/infos/"+escapePath(Slugify(slug))+"/relateds", token)
		},

		// --- Workflows (6) ---
		"idempiere_workflow_list_activities": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			path := "/workflow"
			if uid := argString(args, "userId"); uid != "" {
				path += "/" + escapePath(uid)
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_workflow_approve_activity": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			data := map[string]any{}
			if msg := argString(args, "message"); msg != "" {
				data["message"] = msg
			}
			return callJSONPut(ctx, c, "/workflow/approve/"+escapePath(id), data, token, nil)
		},
		"idempiere_workflow_reject_activity": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			data := map[string]any{}
			if msg := argString(args, "message"); msg != "" {
				data["message"] = msg
			}
			return callJSONPut(ctx, c, "/workflow/reject/"+escapePath(id), data, token, nil)
		},
		"idempiere_workflow_forward_activity": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			userTo, err := requireString(args, "userTo")
			if err != nil {
				return nil, err
			}
			data := map[string]any{"userTo": userTo}
			if msg := argString(args, "message"); msg != "" {
				data["message"] = msg
			}
			return callJSONPut(ctx, c, "/workflow/forward/"+escapePath(id), data, token, nil)
		},
		"idempiere_workflow_acknowledge_activity": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			data := map[string]any{}
			if msg := argString(args, "message"); msg != "" {
				data["message"] = msg
			}
			return callJSONPut(ctx, c, "/workflow/acknowledge/"+escapePath(id), data, token, nil)
		},
		"idempiere_workflow_set_activity_user_choice": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			val, err := requireString(args, "value")
			if err != nil {
				return nil, err
			}
			return callJSONPut(ctx, c, "/workflow/setuserchoice/"+escapePath(id), map[string]any{"value": val}, token, nil)
		},

		// --- Status Lines (2) ---
		"idempiere_status_list_status_lines": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			var params [][2]string
			if f := argString(args, "filter"); f != "" {
				params = append(params, [2]string{"$filter", f})
			}
			if argBool(args, "with_messages", false) {
				params = append(params, [2]string{"with_messages", "true"})
			}
			path := "/statuslines"
			if enc := buildODataQuery(params); enc != "" {
				path += "?" + enc
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_status_get_status_line": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/statuslines/"+escapePath(id), token)
		},

		// --- Charts (3) ---
		"idempiere_chart_get_charts_data": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			path := "/charts/data"
			if f := argString(args, "filter"); f != "" {
				path += "?$filter=" + url.QueryEscape(f)
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_chart_get": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			q := url.Values{}
			if v, ok := args["width"]; ok && v != nil {
				q.Set("width", strconv.Itoa(argInt(args, "width", 0)))
			}
			if v, ok := args["height"]; ok && v != nil {
				q.Set("height", strconv.Itoa(argInt(args, "height", 0)))
			}
			jsonFlag := argString(args, "json")
			if jsonFlag != "" {
				q.Set("json", jsonFlag)
			}
			path := "/charts/" + escapePath(id)
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			if jsonFlag != "" {
				return callJSONGet(ctx, c, path, token)
			}
			data, ct, err := c.GetBinary(ctx, path, token, "*/*")
			if err != nil {
				return nil, err
			}
			if ct == "" {
				ct = "application/octet-stream"
			}
			return wrapBinaryResult(data, ct), nil
		},
		"idempiere_chart_get_data": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/charts/"+escapePath(id)+"/data", token)
		},

		// --- Menu Tree (1) ---
		"idempiere_menu_tree_get": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			id, err := requireString(args, "id")
			if err != nil {
				return nil, err
			}
			return callJSONGet(ctx, c, "/menutree/"+escapePath(id), token)
		},

		// --- File Uploads (7) ---
		"idempiere_upload_initiate": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			return callJSONPost(ctx, c, "/uploads", data, token, nil)
		},
		"idempiere_upload_list_pending_uploads": func(ctx context.Context, _ map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			return callJSONGet(ctx, c, "/uploads", token)
		},
		"idempiere_upload_chunk": func(ctx context.Context, args map[string]any, token string, c *rest.Client, allowLocal bool) (map[string]any, error) {
			uid, err := requireString(args, "uploadId")
			if err != nil {
				return nil, err
			}
			chunkOrder := argInt(args, "chunkOrder", 0)
			if chunkOrder <= 0 {
				return nil, errors.New("'chunkOrder' must be a positive integer")
			}
			totalChunks := argInt64(args, "totalChunks", 0)
			if totalChunks <= 0 {
				return nil, errors.New("'totalChunks' must be a positive integer")
			}
			dataStr, err := requireString(args, "data")
			if err != nil {
				return nil, err
			}
			chunkBytes, err := resolveBinaryData(dataStr, allowLocal)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(chunkBytes)
			headers := map[string]string{
				"X-Total-Chunks":   strconv.FormatInt(totalChunks, 10),
				"X-Content-SHA256": hex.EncodeToString(sum[:]),
				"Content-Type":     "application/octet-stream",
			}
			raw, err := c.PutBinary(ctx, fmt.Sprintf("/uploads/%s/chunks/%d", escapePath(uid), chunkOrder), chunkBytes, token, headers)
			if err != nil {
				return nil, err
			}
			return wrapJSONResult(raw), nil
		},
		"idempiere_upload_get_status": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			uid, err := requireString(args, "uploadId")
			if err != nil {
				return nil, err
			}
			path := "/uploads/" + escapePath(uid)
			if v, ok := args["expiresInSeconds"]; ok && v != nil {
				path += "?expiresInSeconds=" + strconv.Itoa(argInt(args, "expiresInSeconds", 0))
			}
			return callJSONGet(ctx, c, path, token)
		},
		"idempiere_upload_cancel": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			uid, err := requireString(args, "uploadId")
			if err != nil {
				return nil, err
			}
			return callJSONDelete(ctx, c, "/uploads/"+escapePath(uid), token, nil)
		},
		"idempiere_upload_get_uploaded_file": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			uid, err := requireString(args, "uploadId")
			if err != nil {
				return nil, err
			}
			path := "/uploads/" + escapePath(uid) + "/file"
			if jsonFlag := argString(args, "json"); jsonFlag != "" {
				return callJSONGet(ctx, c, path+"?json="+url.QueryEscape(jsonFlag), token)
			}
			return callBinaryGet(ctx, c, path, token, "application/octet-stream")
		},
		"idempiere_upload_copy_uploaded_file": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			uid, err := requireString(args, "uploadId")
			if err != nil {
				return nil, err
			}
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			return callJSONPost(ctx, c, "/uploads/"+escapePath(uid)+"/copy", data, token, nil)
		},

		// --- Batch (1) ---
		"idempiere_execute_batch": func(ctx context.Context, args map[string]any, token string, c *rest.Client, _ bool) (map[string]any, error) {
			data, ok := argObject(args, "data")
			if !ok {
				return nil, errors.New("missing or invalid 'data' object")
			}
			path := "/batch"
			if v, exists := args["transaction"]; exists && v != nil {
				path += fmt.Sprintf("?transaction=%t", argBool(args, "transaction", true))
			}
			return callJSONPost(ctx, c, path, data, token, nil)
		},
	}
}

func callJSONGet(ctx context.Context, c *rest.Client, path, token string) (map[string]any, error) {
	raw, err := c.Get(ctx, path, token)
	if err != nil {
		return nil, err
	}
	return wrapJSONResult(raw), nil
}

func callJSONPost(ctx context.Context, c *rest.Client, path string, body any, token string, headers map[string]string) (map[string]any, error) {
	raw, err := c.Post(ctx, path, body, token, headers)
	if err != nil {
		return nil, err
	}
	return wrapJSONResult(raw), nil
}

func callJSONPut(ctx context.Context, c *rest.Client, path string, body any, token string, headers map[string]string) (map[string]any, error) {
	raw, err := c.Put(ctx, path, body, token, headers)
	if err != nil {
		return nil, err
	}
	return wrapJSONResult(raw), nil
}

func callJSONDelete(ctx context.Context, c *rest.Client, path, token string, headers map[string]string) (map[string]any, error) {
	raw, err := c.Delete(ctx, path, token, headers)
	if err != nil {
		return nil, err
	}
	return wrapJSONResult(raw), nil
}

func callBinaryGet(ctx context.Context, c *rest.Client, path, token, accept string) (map[string]any, error) {
	data, _, err := c.GetBinary(ctx, path, token, accept)
	if err != nil {
		return nil, err
	}
	return wrapBinaryResult(data, accept), nil
}
