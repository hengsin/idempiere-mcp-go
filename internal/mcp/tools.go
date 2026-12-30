package mcp

import "sort"

func prop(typ, desc string) Property {
	return Property{Type: typ, Description: desc}
}

func makeTool(name, desc string, required []string, props map[string]Property) Tool {
	if required == nil {
		required = []string{}
	}
	if props == nil {
		props = map[string]Property{}
	}
	return Tool{
		Name:        name,
		Description: desc,
		InputSchema: InputSchema{
			Type:       "object",
			Properties: props,
			Required:   required,
		},
	}
}

const (
	odataFilterDesc = "OData Filter. Examples: 'GrandTotal gt 1000 and IsActive eq true', \"contains(tolower(Name), 'service')\", \"startswith(DocumentNo, 'INV-')\"."
	modelHint       = "Table Name (e.g. C_Order). Check 'idempiere://metadata/models' or use 'idempiere_model_list_models'."
	windowHint      = "Window name (ad_window.name). Use 'idempiere_window_list_windows' to search for windows."
	processHint     = "Process value/search key (ad_process.value). Check 'idempiere://metadata/processes' or search 'ad_process'."
	migrationLogD   = "Optional. If true, log SQL migration script on server (requires System Administrator on System client)."
	adempiereSysD   = "Optional. If true, enable Dictionary Maintenance mode and use centralized IDs (requires System Administrator on System client)."
	migrationCmtD   = "Optional. Migration script comment, e.g. 'IDEMPIERE-1234 Short description' (requires System Administrator on System client)."
)

func addMigrationProps(p map[string]Property) map[string]Property {
	p["logMigrationScript"] = prop("boolean", migrationLogD)
	p["adempiereSys"] = prop("boolean", adempiereSysD)
	p["migrationScriptComment"] = prop("string", migrationCmtD)
	return p
}

// buildToolCatalog returns all 85 operational MCP tools sorted by name.
// Legacy auth tools and _authorization_bearer arguments are intentionally omitted.
func buildToolCatalog(allowLocalFiles bool) []Tool {
	dataDesc := "Base64-encoded file content (requires 'name'), or object {\"name\": \"file.txt\", \"data\": \"<base64>\", \"overwrite\": true}."
	chunkDesc := "Base64-encoded chunk bytes."
	if allowLocalFiles {
		dataDesc = "Local file path, file:// URI, or base64-encoded content (with 'name')."
		chunkDesc = "Local file path, file:// URI, or base64-encoded chunk bytes."
	}

	tools := []Tool{
		// --- Data Models & Tables (14) ---
		makeTool("idempiere_model_search_records",
			"Search iDempiere records. Use 'idempiere_model_get_yaml' or query 'ad_table'/'ad_column' to discover schemas and relations.",
			[]string{"model"},
			map[string]Property{
				"model":  prop("string", modelHint),
				"filter": prop("string", odataFilterDesc),
				"limit":  prop("integer", "Max records (default 10)."),
				"offset": prop("integer", "Records to skip (default 0)."),
			}),
		makeTool("idempiere_model_get_record",
			"Get a record by ID (Integer or UUID).",
			[]string{"model", "id"},
			map[string]Property{
				"model": prop("string", modelHint),
				"id":    prop("string", "Record ID or UUID."),
			}),
		makeTool("idempiere_model_create_record",
			"Create a record. Ask user for missing mandatory fields and confirmation before saving unless told otherwise.",
			[]string{"model", "data"},
			addMigrationProps(map[string]Property{
				"model": prop("string", modelHint),
				"data":  prop("object", "JSON object of fields. Optional 'doc-action': CO, VO, RE, RC, RA, PR, CL."),
			})),
		makeTool("idempiere_model_update_record",
			"Update a record. Ask user for confirmation before saving unless told otherwise.",
			[]string{"model", "id", "data"},
			addMigrationProps(map[string]Property{
				"model": prop("string", modelHint),
				"id":    prop("string", "Record ID or UUID."),
				"data":  prop("object", "Fields to update. Optional 'doc-action': CO, VO, RE, RC, RA, PR, CL."),
			})),
		makeTool("idempiere_model_delete_record",
			"Delete record by ID. Ask user for confirmation before deleting unless told otherwise.",
			[]string{"tableName", "record_id"},
			addMigrationProps(map[string]Property{
				"tableName": prop("string", modelHint),
				"record_id": prop("string", "Record ID or UUID."),
			})),
		makeTool("idempiere_model_get_record_property",
			"Get property value of a record.",
			[]string{"tableName", "record_id", "columnName"},
			map[string]Property{
				"tableName":  prop("string", modelHint),
				"record_id":  prop("string", "Record ID or UUID."),
				"columnName": prop("string", "Column name."),
			}),
		makeTool("idempiere_model_get_record_attachments",
			"Get list of attachments of a record.",
			[]string{"tableName", "record_id"},
			map[string]Property{
				"tableName": prop("string", modelHint),
				"record_id": prop("string", "Record ID or UUID."),
			}),
		makeTool("idempiere_model_add_record_attachment",
			"Add or update attachment on a record.",
			[]string{"tableName", "record_id", "data"},
			map[string]Property{
				"tableName": prop("string", modelHint),
				"record_id": prop("string", "Record ID or UUID."),
				"data":      prop("string", dataDesc),
				"name":      prop("string", "Attachment file name (required for base64 input)."),
				"overwrite": prop("boolean", "Optional overwrite flag."),
			}),
		makeTool("idempiere_model_delete_record_attachment",
			"Delete attachments of a record.",
			[]string{"tableName", "record_id"},
			map[string]Property{
				"tableName": prop("string", modelHint),
				"record_id": prop("string", "Record ID or UUID."),
			}),
		makeTool("idempiere_model_get_record_attachments_zip",
			"Get attachments of a record as a ZIP archive.",
			[]string{"tableName", "record_id"},
			map[string]Property{
				"tableName": prop("string", modelHint),
				"record_id": prop("string", "Record ID or UUID."),
			}),
		makeTool("idempiere_model_get_record_attachment_by_name",
			"Get a specific attachment of a record by file name.",
			[]string{"tableName", "record_id", "fileName"},
			map[string]Property{
				"tableName": prop("string", modelHint),
				"record_id": prop("string", "Record ID or UUID."),
				"fileName":  prop("string", "File name."),
			}),
		makeTool("idempiere_model_print_record",
			"Print document of a record.",
			[]string{"tableName", "record_id"},
			map[string]Property{
				"tableName": prop("string", modelHint),
				"record_id": prop("string", "Record ID or UUID."),
			}),
		makeTool("idempiere_model_list_models",
			"List application models (tables).",
			nil,
			map[string]Property{
				"filter": prop("string", odataFilterDesc),
			}),
		makeTool("idempiere_model_get_yaml",
			"Get OpenAPI YAML schema for a model (table).",
			[]string{"tableName"},
			map[string]Property{
				"tableName": prop("string", modelHint),
			}),

		// --- Processes & Reports (2) ---
		makeTool("idempiere_process_get_info",
			"Get details of a process by value/search key (ad_process.value).",
			[]string{"process_value"},
			map[string]Property{
				"process_value": prop("string", processHint),
			}),
		makeTool("idempiere_process_run",
			"Run a process or report.",
			[]string{"process_value"},
			addMigrationProps(map[string]Property{
				"process_value": prop("string", processHint),
				"parameters":    prop("object", "Process parameters as a JSON object."),
				"record_id":     prop("integer", "Optional record ID to run process for."),
			})),

		// --- Server Jobs (6) ---
		makeTool("idempiere_server_job_list_jobs", "Get server jobs.", nil, nil),
		makeTool("idempiere_server_job_get", "Get server job by ID.",
			[]string{"server_id"}, map[string]Property{"server_id": prop("string", "Server job ID.")}),
		makeTool("idempiere_server_job_get_logs", "Get server job logs by ID.",
			[]string{"server_id"}, map[string]Property{"server_id": prop("string", "Server job ID.")}),
		makeTool("idempiere_server_job_toggle_state", "Toggle server job state (stop to start and vice versa).",
			[]string{"server_id"}, map[string]Property{"server_id": prop("string", "Server job ID.")}),
		makeTool("idempiere_server_job_run", "Run server job by ID.",
			[]string{"server_id"}, map[string]Property{"server_id": prop("string", "Server job ID.")}),
		makeTool("idempiere_server_job_reload_jobs", "Reload all server jobs.", nil, nil),

		// --- Schedulers (3) ---
		makeTool("idempiere_scheduler_get_details", "Get scheduler details by ID.",
			[]string{"scheduler_id"}, map[string]Property{"scheduler_id": prop("string", "Scheduler ID.")}),
		makeTool("idempiere_scheduler_create_job", "Create new server job for scheduler.",
			[]string{"scheduler_id"}, map[string]Property{"scheduler_id": prop("string", "Scheduler ID.")}),
		makeTool("idempiere_scheduler_delete_job", "Remove server job of a scheduler. Ask user for confirmation unless told otherwise.",
			[]string{"scheduler_id"}, map[string]Property{"scheduler_id": prop("string", "Scheduler ID.")}),

		// --- Windows & Tabs (12) ---
		makeTool("idempiere_window_list_windows",
			"Get list of windows.",
			nil,
			map[string]Property{"filter": prop("string", odataFilterDesc)}),
		makeTool("idempiere_window_get_tabs",
			"Get list of tabs of a window.",
			[]string{"window_name"},
			map[string]Property{"window_name": prop("string", windowHint)}),
		makeTool("idempiere_window_get_tab_fields",
			"Get list of fields of a window tab.",
			[]string{"window_name", "tab_name"},
			map[string]Property{
				"window_name": prop("string", windowHint),
				"tab_name":    prop("string", "Window tab name (ad_tab.name)."),
			}),
		makeTool("idempiere_window_get_records",
			"Search records of a window.",
			[]string{"window_name"},
			map[string]Property{
				"window_name": prop("string", windowHint),
				"filter":      prop("string", odataFilterDesc),
				"sort_column": prop("string", "Column to sort by, use ! prefix for descending."),
				"page_no":     prop("integer", "Current page number (default 0)."),
			}),
		makeTool("idempiere_window_create_record",
			"Create window record triggering window callouts, defaults, and validations. Ask user for confirmation before saving unless told otherwise.",
			[]string{"window_name", "data"},
			addMigrationProps(map[string]Property{
				"window_name": prop("string", windowHint),
				"data":        prop("object", "JSON object using column names. Optional 'doc-action': CO, VO, RE, RC, RA, PR, CL."),
				"save":        prop("boolean", "If false, applies defaults/callouts without saving (default true)."),
			})),
		makeTool("idempiere_window_get_record",
			"Get window record by ID.",
			[]string{"window_name", "record_id"},
			map[string]Property{
				"window_name": prop("string", windowHint),
				"record_id":   prop("string", "Record ID or UUID."),
				"expand":      prop("string", "Comma-separated list of child tabs to load."),
			}),
		makeTool("idempiere_window_print_record",
			"Print document of a window record.",
			[]string{"window_name", "record_id"},
			map[string]Property{
				"window_name": prop("string", windowHint),
				"record_id":   prop("string", "Record ID or UUID."),
			}),
		makeTool("idempiere_window_get_tab_record",
			"Get tab record by ID.",
			[]string{"window_name", "tab_name", "record_id"},
			map[string]Property{
				"window_name": prop("string", windowHint),
				"tab_name":    prop("string", "Tab name (ad_tab.name)."),
				"record_id":   prop("string", "Record ID or UUID."),
			}),
		makeTool("idempiere_window_update_tab_record",
			"Update tab record by ID. Ask user for confirmation before saving unless told otherwise.",
			[]string{"window_name", "tab_name", "record_id", "data"},
			addMigrationProps(map[string]Property{
				"window_name": prop("string", windowHint),
				"tab_name":    prop("string", "Tab name (ad_tab.name)."),
				"record_id":   prop("string", "Record ID or UUID."),
				"data":        prop("object", "JSON object using column names. Optional 'doc-action': CO, VO, RE, RC, RA, PR, CL."),
				"save":        prop("boolean", "If false, applies defaults/callouts without saving (default true)."),
			})),
		makeTool("idempiere_window_delete_tab_record",
			"Delete tab record by ID. Ask user for confirmation before deleting unless told otherwise.",
			[]string{"window_name", "tab_name", "record_id"},
			addMigrationProps(map[string]Property{
				"window_name": prop("string", windowHint),
				"tab_name":    prop("string", "Tab name (ad_tab.name)."),
				"record_id":   prop("string", "Record ID or UUID."),
			})),
		makeTool("idempiere_window_get_child_tab_records",
			"Get child tab records.",
			[]string{"window_name", "tab_name", "record_id", "child_tab_name"},
			map[string]Property{
				"window_name":    prop("string", windowHint),
				"tab_name":       prop("string", "Parent tab name (ad_tab.name)."),
				"record_id":      prop("string", "Parent record ID or UUID."),
				"child_tab_name": prop("string", "Child tab name (ad_tab.name)."),
			}),
		makeTool("idempiere_window_create_child_tab_record",
			"Create child tab record. Ask user for confirmation before saving unless told otherwise.",
			[]string{"window_name", "tab_name", "record_id", "child_tab_name", "data"},
			addMigrationProps(map[string]Property{
				"window_name":    prop("string", windowHint),
				"tab_name":       prop("string", "Parent tab name (ad_tab.name)."),
				"record_id":      prop("string", "Parent record ID or UUID."),
				"child_tab_name": prop("string", "Child tab name (ad_tab.name)."),
				"data":           prop("object", "JSON object using column names."),
				"save":           prop("boolean", "If false, applies defaults/callouts without saving (default true)."),
			})),

		// --- Views (14) ---
		makeTool("idempiere_view_list_views", "List available views.", nil,
			map[string]Property{"filter": prop("string", odataFilterDesc)}),
		makeTool("idempiere_view_get_yaml", "Get OpenAPI YAML schema for a view.",
			[]string{"viewName"}, map[string]Property{"viewName": prop("string", "View name.")}),
		makeTool("idempiere_view_search_records", "Search records in a view.",
			[]string{"viewName"},
			map[string]Property{
				"viewName":    prop("string", "View name."),
				"filter":      prop("string", odataFilterDesc),
				"sort_column": prop("string", "Column to sort by (optional)."),
				"limit":       prop("integer", "Max records (default 10)."),
				"offset":      prop("integer", "Records to skip (default 0)."),
			}),
		makeTool("idempiere_view_create_record", "Create a record in a view.",
			[]string{"viewName", "data"},
			map[string]Property{"viewName": prop("string", "View name."), "data": prop("object", "JSON object of fields.")}),
		makeTool("idempiere_view_get_record", "Get a record by ID from a view.",
			[]string{"viewName", "id"},
			map[string]Property{"viewName": prop("string", "View name."), "id": prop("string", "Record ID or UUID.")}),
		makeTool("idempiere_view_update_record", "Update a record in a view.",
			[]string{"viewName", "id", "data"},
			map[string]Property{
				"viewName": prop("string", "View name."),
				"id":       prop("string", "Record ID or UUID."),
				"data":     prop("object", "Fields to update."),
			}),
		makeTool("idempiere_view_delete_record", "Delete a record from a view.",
			[]string{"viewName", "id"},
			map[string]Property{"viewName": prop("string", "View name."), "id": prop("string", "Record ID or UUID.")}),
		makeTool("idempiere_view_get_record_property", "Get a property of a view record.",
			[]string{"viewName", "id", "columnName"},
			map[string]Property{
				"viewName":   prop("string", "View name."),
				"id":         prop("string", "Record ID or UUID."),
				"columnName": prop("string", "Column name."),
			}),
		makeTool("idempiere_view_get_record_attachments", "Get attachments of a view record.",
			[]string{"viewName", "id"},
			map[string]Property{"viewName": prop("string", "View name."), "id": prop("string", "Record ID or UUID.")}),
		makeTool("idempiere_view_add_record_attachment", "Add an attachment to a view record.",
			[]string{"viewName", "id", "data"},
			map[string]Property{
				"viewName": prop("string", "View name."),
				"id":       prop("string", "Record ID or UUID."),
				"data":     prop("object", "JSON object with required keys 'name' and 'data' (base64)."),
			}),
		makeTool("idempiere_view_delete_record_attachments", "Delete attachments of a view record.",
			[]string{"viewName", "id"},
			map[string]Property{"viewName": prop("string", "View name."), "id": prop("string", "Record ID or UUID.")}),
		makeTool("idempiere_view_get_record_attachments_zip", "Get attachments of a view record as ZIP.",
			[]string{"viewName", "id"},
			map[string]Property{"viewName": prop("string", "View name."), "id": prop("string", "Record ID or UUID.")}),
		makeTool("idempiere_view_get_record_attachment_by_name", "Get a specific attachment from a view record.",
			[]string{"viewName", "id", "fileName"},
			map[string]Property{
				"viewName": prop("string", "View name."),
				"id":       prop("string", "Record ID or UUID."),
				"fileName": prop("string", "File name."),
			}),
		makeTool("idempiere_view_print_record", "Print a view record.",
			[]string{"viewName", "id"},
			map[string]Property{"viewName": prop("string", "View name."), "id": prop("string", "Record ID or UUID.")}),

		// --- References (1) ---
		makeTool("idempiere_reference_get", "Get reference definition.",
			[]string{"id"}, map[string]Property{"id": prop("string", "Reference ID, UUID, or Name.")}),

		// --- Caches (2) ---
		makeTool("idempiere_cache_list_caches", "List active caches (Admin only).", nil,
			map[string]Property{
				"table_name": prop("string", "Optional table name filter."),
				"name":       prop("string", "Optional name filter."),
			}),
		makeTool("idempiere_cache_reset", "Reset cache (Admin only).", nil,
			map[string]Property{"record_id": prop("integer", "Optional record ID.")}),

		// --- Server Nodes & Logs (6) ---
		makeTool("idempiere_node_list_nodes", "List server nodes.", nil, nil),
		makeTool("idempiere_node_get", "Get server node details.",
			[]string{"id"}, map[string]Property{"id": prop("string", "Node UUID.")}),
		makeTool("idempiere_node_get_logs", "Get list of log files for a node.",
			[]string{"id"}, map[string]Property{"id": prop("string", "Node UUID.")}),
		makeTool("idempiere_node_delete_log", "Remove server log files for a node.",
			[]string{"id"}, map[string]Property{"id": prop("string", "Node UUID.")}),
		makeTool("idempiere_node_get_log_file", "Get server log file content.",
			[]string{"id", "fileName"},
			map[string]Property{"id": prop("string", "Node UUID."), "fileName": prop("string", "Log file name.")}),
		makeTool("idempiere_node_rotate_log", "Rotate server log for a node.",
			[]string{"id"}, map[string]Property{"id": prop("string", "Node UUID.")}),

		// --- Info Windows (5) ---
		makeTool("idempiere_info_list_info_windows", "Get list of info windows.", nil,
			map[string]Property{"filter": prop("string", odataFilterDesc)}),
		makeTool("idempiere_info_get_info_window_data", "Get records using info window.",
			[]string{"infoSlug"},
			map[string]Property{
				"infoSlug":     prop("string", "Info window slug."),
				"parameters":   prop("string", "JSON for info window query parameters (optional)."),
				"where_clause": prop("string", "Where clause (optional)."),
				"order_by":     prop("string", "Order by clause (optional)."),
				"page_no":      prop("integer", "Current page number (default 0)."),
			}),
		makeTool("idempiere_info_get_info_window_columns", "Get column definitions of an info window.",
			[]string{"infoSlug"}, map[string]Property{"infoSlug": prop("string", "Info window slug.")}),
		makeTool("idempiere_info_get_info_window_processes", "Get process definitions of an info window.",
			[]string{"infoSlug"}, map[string]Property{"infoSlug": prop("string", "Info window slug.")}),
		makeTool("idempiere_info_get_info_window_related_infos", "Get related info windows of an info window.",
			[]string{"infoSlug"}, map[string]Property{"infoSlug": prop("string", "Info window slug.")}),

		// --- Workflows (6) ---
		makeTool("idempiere_workflow_list_activities", "Get workflow nodes for user.", nil,
			map[string]Property{"userId": prop("string", "Optional user ID/UUID (defaults to current user).")}),
		makeTool("idempiere_workflow_approve_activity", "Approve a pending workflow activity.",
			[]string{"id"},
			map[string]Property{"id": prop("string", "Activity ID/UUID."), "message": prop("string", "Approval message (optional).")}),
		makeTool("idempiere_workflow_reject_activity", "Reject a pending workflow activity.",
			[]string{"id"},
			map[string]Property{"id": prop("string", "Activity ID/UUID."), "message": prop("string", "Reject message (optional).")}),
		makeTool("idempiere_workflow_forward_activity", "Forward a pending workflow activity.",
			[]string{"id", "userTo"},
			map[string]Property{
				"id":      prop("string", "Activity ID/UUID."),
				"userTo":  prop("string", "User ID/UUID to forward to."),
				"message": prop("string", "Forward message (optional)."),
			}),
		makeTool("idempiere_workflow_acknowledge_activity", "Acknowledge a pending workflow activity.",
			[]string{"id"},
			map[string]Property{"id": prop("string", "Activity ID/UUID."), "message": prop("string", "Acknowledge message (optional).")}),
		makeTool("idempiere_workflow_set_activity_user_choice", "Set user selection value.",
			[]string{"id", "value"},
			map[string]Property{"id": prop("string", "Activity ID/UUID."), "value": prop("string", "Value to set.")}),

		// --- Status Lines (2) ---
		makeTool("idempiere_status_list_status_lines", "Get list of status lines.", nil,
			map[string]Property{
				"filter":        prop("string", odataFilterDesc),
				"with_messages": prop("boolean", "Include output messages."),
			}),
		makeTool("idempiere_status_get_status_line", "Get output message of a status line.",
			[]string{"id"}, map[string]Property{"id": prop("string", "Status line ID/UUID.")}),

		// --- Charts (3) ---
		makeTool("idempiere_chart_get_charts_data", "Get multiple chart data.", nil,
			map[string]Property{"filter": prop("string", odataFilterDesc)}),
		makeTool("idempiere_chart_get", "Get chart as image or JSON data.",
			[]string{"id"},
			map[string]Property{
				"id":     prop("string", "Chart ID/UUID."),
				"width":  prop("integer", "Optional width."),
				"height": prop("integer", "Optional height."),
				"json":   prop("string", "Optional. If present, return as JSON."),
			}),
		makeTool("idempiere_chart_get_data", "Get chart data.",
			[]string{"id"}, map[string]Property{"id": prop("string", "Chart ID/UUID.")}),

		// --- Menu Tree (1) ---
		makeTool("idempiere_menu_tree_get", "Get menu tree by ID.",
			[]string{"id"}, map[string]Property{"id": prop("string", "Menu tree ID/UUID.")}),

		// --- File Uploads (7) ---
		makeTool("idempiere_upload_initiate", "Initiate new upload session.",
			[]string{"data"}, map[string]Property{"data": prop("object", "UploadInitiationRequest info.")}),
		makeTool("idempiere_upload_list_pending_uploads", "Retrieves pending uploads from current user.", nil, nil),
		makeTool("idempiere_upload_chunk", "Upload a chunk for an upload session.",
			[]string{"uploadId", "chunkOrder", "totalChunks", "data"},
			map[string]Property{
				"uploadId":    prop("string", "Upload UUID."),
				"chunkOrder":  prop("integer", "Chunk sequence (starts from 1)."),
				"totalChunks": prop("integer", "Total number of chunks."),
				"data":        prop("string", chunkDesc),
			}),
		makeTool("idempiere_upload_get_status", "Retrieves status of an ongoing or completed upload.",
			[]string{"uploadId"},
			map[string]Property{
				"uploadId":         prop("string", "Upload UUID."),
				"expiresInSeconds": prop("integer", "Presigned URL expiration."),
			}),
		makeTool("idempiere_upload_cancel", "Cancels an ongoing or completed upload.",
			[]string{"uploadId"}, map[string]Property{"uploadId": prop("string", "Upload UUID.")}),
		makeTool("idempiere_upload_get_uploaded_file", "Get uploaded file content.",
			[]string{"uploadId"},
			map[string]Property{
				"uploadId": prop("string", "Upload UUID."),
				"json":     prop("string", "If present, return as JSON."),
			}),
		makeTool("idempiere_upload_copy_uploaded_file", "Copy uploaded file to attachment, image or archive.",
			[]string{"uploadId", "data"},
			map[string]Property{
				"uploadId": prop("string", "Upload UUID."),
				"data":     prop("object", "CopyUploadedFileRequest info."),
			}),

		// --- Batch Execution (1) ---
		makeTool("idempiere_execute_batch", "Execute batch request.",
			[]string{"data"},
			map[string]Property{
				"data":        prop("object", "BatchRequest info."),
				"transaction": prop("boolean", "Process in single transaction (default true)."),
			}),
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Name < tools[j].Name
	})
	return tools
}
