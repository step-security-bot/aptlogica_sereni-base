package handlers

import (
	"fmt"
	"net/http"
	"serenibase/internal/dto"
	"serenibase/internal/services/interfaces"
	"serenibase/internal/utils/response"
	responseConst "serenibase/internal/utils/response/constants"

	"github.com/gin-gonic/gin"
)

type BaseHandler struct {
	baseManagementService interfaces.BaseManagementService
	importService         interfaces.ImportService
}

func NewBaseHandler(baseManagementService interfaces.BaseManagementService, importService interfaces.ImportService) *BaseHandler {
	return &BaseHandler{baseManagementService: baseManagementService, importService: importService}
}

func (h *BaseHandler) CreateBase(c *gin.Context) {
	// Get form values
	title := c.PostForm("title")
	description := c.PostForm("description")
	workspaceID := c.PostForm("workspace_id")

	if title == "" || workspaceID == "" {
		response.SendError(c, "title and workspace_id are required")
		return
	}

	// Get optional image file
	file, _ := c.FormFile("image")

	schemaNameVal, _ := c.Get("schema")
	schemaName, _ := schemaNameVal.(string)

	userIdVal, _ := c.Get("user_id")
	userId, _ := userIdVal.(string)

	req := dto.CreateBaseRequest{
		Title:       title,
		Description: &description,
		WorkspaceID: workspaceID,
		CreatedBy:   userId,
	}

	base, err := h.baseManagementService.CreateBaseWithImage(c.Request.Context(), req, schemaName, userId, file)
	if err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	response.SendSuccess(c, "base created successfully", base)
}

func (h *BaseHandler) PreviewAiBase(c *gin.Context) {
	var body struct {
		Prompt string `json:"prompt" binding:"required"`
	}

	// Accept JSON or form; only prompt is required
	if err := c.ShouldBind(&body); err != nil {
		response.SendError(c, responseConst.Error.InvalidPayload)
		return
	}

	userIdVal, _ := c.Get("user_id")
	userId, _ := userIdVal.(string)

	req := dto.CreateTableRequest{
		Prompt:    body.Prompt,
		CreatedBy: userId,
	}

	if req.CreatedBy == "" {
		req.CreatedBy = userId
	}

	// fmt.Println("PreviewAiTable", req.Prompt)

	aiSchema, err := h.importService.FetchAiBaseSchema(c, req.Prompt)
	fmt.Println("aiSchema------>", aiSchema)
	if err != nil {
		fmt.Println("err===>>>", err)
		response.CheckAndSendError(c, err)
		return
	}

	// Return raw AI schema so frontend can preview/edit without meta block
	resp := response.StandardResponse{
		Success: true,
		Message: "Base fetched successfully",
		Data:    aiSchema,
	}
	c.JSON(http.StatusOK, resp)
}

func (h *BaseHandler) ApplyAiBase(c *gin.Context) {
	var body struct {
		dto.AiBaseResponse
		WorkspaceID string `json:"workspace_id"`
		SampleData  bool   `json:"sample_data"`
		Row         int    `json:"row"`
	}

	if err := c.ShouldBindJSON(&body); err != nil {
		response.SendError(c, responseConst.Error.InvalidPayload)
		return
	}

	aiBaseResp := body.AiBaseResponse
	// fmt.Println("base response----->", aiBaseResp)

	if aiBaseResp.BaseName == "" || body.WorkspaceID == "" || len(aiBaseResp.Tables) == 0 {
		response.SendError(c, responseConst.Error.InvalidPayload)
		return
	}

	schemaNameVal, _ := c.Get("schema")
	schemaName, _ := schemaNameVal.(string)

	userIdVal, _ := c.Get("user_id")
	userId, _ := userIdVal.(string)

	baseReq := dto.CreateBaseRequest{
		Title:       aiBaseResp.BaseName,
		WorkspaceID: body.WorkspaceID,
		CreatedBy:   userId,
	}
	if baseReq.CreatedBy == "" {
		baseReq.CreatedBy = userId
	}

	base, err := h.baseManagementService.CreateBase(c.Request.Context(), baseReq, schemaName, userId)
	if err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	applyReq := dto.CreateTableRequest{
		BaseID:      base.ID.String(),
		WorkspaceID: body.WorkspaceID,
		CreatedBy:   userId,
	}
	if applyReq.CreatedBy == "" {
		applyReq.CreatedBy = userId
	}

	if _, err := h.importService.ApplyAiBaseSchema(c, schemaName, applyReq, aiBaseResp, body.SampleData, body.Row); err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	response.SendSuccess(c, responseConst.TableSuccess.TableCreated, "okay")
}

func (h *BaseHandler) GetBaseByID(c *gin.Context) {
	id := c.Param("id")

	schemaNameVal, _ := c.Get("schema")
	schemaName, _ := schemaNameVal.(string)

	base, err := h.baseManagementService.GetBaseByID(c.Request.Context(), schemaName, id)
	if err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	response.SendSuccess(c, "base retrieved successfully", base)
}

func (h *BaseHandler) UpdateBase(c *gin.Context) {
	id := c.Param("id")

	req := dto.BaseUpdate{}

	// Get optional title from form
	title := c.PostForm("title")
	if title != "" {
		req.Title = &title
	}

	// Get optional description from form
	description := c.PostForm("description")
	if description != "" {
		req.Description = &description
	}

	// Get optional status from form
	status := c.PostForm("status")
	if status != "" {
		req.Status = &status
	}

	// Get optional visibility from form
	visibility := c.PostForm("visibility")
	if visibility != "" {
		req.Visibility = &visibility
	}

	// Get optional type from form
	baseType := c.PostForm("type")
	if baseType != "" {
		req.Type = &baseType
	}

	// Handle image file upload if provided
	fileHeader, err := c.FormFile("image")
	if err == nil && fileHeader != nil {
		// Image will be handled separately in the service
		// For now, we just accept the file and pass it
	}

	schemaNameVal, _ := c.Get("schema")
	schemaName, _ := schemaNameVal.(string)

	userIdVal, _ := c.Get("user_id")
	userId, _ := userIdVal.(string)

	req.UpdatedBy = userId

	updatedBase, err := h.baseManagementService.UpdateBase(c.Request.Context(), schemaName, id, req, userId)
	if err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	// Handle image upload if file was provided
	if fileHeader != nil {
		_, imgErr := h.baseManagementService.AddBaseImage(c.Request.Context(), schemaName, id, fileHeader, userId)
		if imgErr != nil {
			response.CheckAndSendError(c, imgErr)
			return
		}
	}

	response.SendSuccess(c, "base updated successfully", updatedBase)
}

func (h *BaseHandler) DeleteBase(c *gin.Context) {
	id := c.Param("id")

	schemaNameVal, _ := c.Get("schema")
	schemaName, _ := schemaNameVal.(string)

	if err := h.baseManagementService.DeleteBase(c.Request.Context(), schemaName, id); err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	response.SendSuccess(c, "base deleted successfully", nil)
}

func (h *BaseHandler) GetTablesByBaseId(c *gin.Context) {
	id := c.Param("id")

	schemaNameVal, _ := c.Get("schema")
	schemaName, _ := schemaNameVal.(string)

	tables, err := h.baseManagementService.GetTablesByBaseId(c.Request.Context(), schemaName, id)
	if err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	response.SendSuccess(c, "tables retrieved successfully", tables)
}

func (h *BaseHandler) AddBaseImage(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		response.SendError(c, "invalid base id")
		return
	}

	file, err := c.FormFile("image")
	if err != nil {
		response.SendError(c, "invalid image file")
		return
	}

	schemaNameVal, _ := c.Get("schema")
	schemaName, _ := schemaNameVal.(string)

	userIdVal, _ := c.Get("user_id")
	userId, _ := userIdVal.(string)

	updatedBase, err := h.baseManagementService.AddBaseImage(c.Request.Context(), schemaName, id, file, userId)
	if err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	response.SendSuccess(c, "base image added successfully", updatedBase)
}

func (h *BaseHandler) RemoveBaseImage(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		response.SendError(c, "invalid base id")
		return
	}

	schemaNameVal, _ := c.Get("schema")
	schemaName, _ := schemaNameVal.(string)

	userIdVal, _ := c.Get("user_id")
	userId, _ := userIdVal.(string)

	updatedBase, err := h.baseManagementService.RemoveBaseImage(c.Request.Context(), schemaName, id, userId)
	if err != nil {
		response.CheckAndSendError(c, err)
		return
	}

	response.SendSuccess(c, "base image removed successfully", updatedBase)
}
