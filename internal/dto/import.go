package dto

type ImportTableRequest struct {
	BaseID      string `form:"base_id" json:"base_id" binding:"required"`
	WorkspaceID string `form:"workspace_id" json:"workspace_id" binding:"required"`
	TableName   string `form:"table_name" json:"table_name" binding:"required"`
	OrderIndex  int    `form:"order_index" json:"order_index"`
	CreatedBy   string `form:"created_by" json:"created_by,omitempty"`
}

type ImportTableResponse struct {
	TableResponse
}

type ImportBaseResponse struct {
	BaseResponse
}

type Relation struct {
	Type        string `json:"type"`
	SourceTable string `json:"source_table"`
	TargetTable string `json:"target_table"`
}

// AI Table JSON structures
type AiTableField struct {
	Name string                 `json:"name"`
	Type string                 `json:"type"`
	Meta map[string]interface{} `json:"meta"`
}

type AiTable struct {
	Name   string         `json:"name"`
	Fields []AiTableField `json:"fields"`
}

type AiTableResponse struct {
	Tables    []AiTable  `json:"tables"`
	Relations []Relation `json:"relations"`
}
type AiBaseResponse struct {
	BaseName  string     `json:"base_name"`
	Relations []Relation `json:"relations"`
	Tables    []AiTable  `json:"tables"`
}
