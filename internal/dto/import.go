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
	RelationType string `json:"relation_type"`
	RelatedTable string `json:"related_table"`
}
// AI Table JSON structures
type AiTableField struct {
	Name string                 `json:"name"`
	Type string                 `json:"type"`
	Meta map[string]interface{} `json:"meta"`
}

type AiTable struct {
	Name      string     `json:"name"`
	Relations []Relation `json:"relations"`
	Fields    []AiTableField    `json:"fields"`
}

type AiTableResponse struct {
	Tables []AiTable `json:"tables"`
}
type AiBaseResponse struct {
	BaseName string    `json:"base_name"`
	Tables   []AiTable `json:"tables"`
}
