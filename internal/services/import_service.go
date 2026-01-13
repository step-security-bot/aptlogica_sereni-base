package services

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"serenibase/internal/dto"
	antivirusProviderInterface "serenibase/internal/providers/antivirus/interfaces"
	"serenibase/internal/providers/logger"
	"serenibase/internal/services/interfaces"
	"serenibase/internal/utils/helpers"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

type importService struct {
	tableService          interfaces.TableManagementService
	baseManagementService interfaces.BaseManagementService
	antivirusProvider     antivirusProviderInterface.Provider
	aiServiceURL          string
	httpClient            *http.Client
}

func NewImportService(tableService interfaces.TableManagementService, baseManagementService interfaces.BaseManagementService, antivirusProvider antivirusProviderInterface.Provider, aiServiceURL string) interfaces.ImportService {
	return &importService{
		tableService:          tableService,
		baseManagementService: baseManagementService,
		antivirusProvider:     antivirusProvider,
		aiServiceURL:          strings.TrimRight(aiServiceURL, "/"),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (s *importService) Import(ctx context.Context, schemaName string, req dto.CreateTableRequest, file *multipart.FileHeader) (dto.ImportTableResponse, error) {
	lg := logger.Get()

	// 1. Scan file with antivirus before processing
	if s.antivirusProvider != nil {
		f, err := file.Open()
		if err != nil {
			lg.Error().Stack().Err(err).Str("file", file.Filename).Msg("Failed to open CSV file for antivirus scan")
			return dto.ImportTableResponse{}, err
		}
		scanResult, scanErr := s.antivirusProvider.ScanReader(ctx, file.Filename, f)
		f.Close()
		if scanErr != nil {
			lg.Error().Stack().Err(scanErr).Str("file", file.Filename).Str("threat", scanResult.Threat).Msg("Antivirus scan detected threat")
			return dto.ImportTableResponse{}, fmt.Errorf("file '%s' is infected or contains malicious content", file.Filename)
		}
		lg.Info().Str("file", file.Filename).Msg("Antivirus scan passed")
	}

	// 2. Create base if base_id is not provided
	if req.BaseID == "" {
		if req.WorkspaceID == "" {
			lg.Error().Msg("workspace_id is required when base_id is not provided")
			return dto.ImportTableResponse{}, fmt.Errorf("workspace_id is required when base_id is not provided")
		}

		baseName := req.Title + "_base"
		lg.Info().Str("baseName", baseName).Str("workspaceID", req.WorkspaceID).Msg("Creating new base for import")

		createBaseReq := dto.CreateBaseRequest{
			Title:       baseName,
			Description: helpers.StringPtr("Auto-created base for table import"),
			WorkspaceID: req.WorkspaceID,
			CreatedBy:   req.CreatedBy,
		}

		newBase, err := s.baseManagementService.CreateBase(ctx, createBaseReq, schemaName, req.CreatedBy)
		if err != nil {
			lg.Error().Stack().Err(err).Str("baseName", baseName).Msg("Failed to create base for import")
			return dto.ImportTableResponse{}, fmt.Errorf("failed to create base: %w", err)
		}

		req.BaseID = newBase.ID.String()
		lg.Info().Str("baseID", req.BaseID).Str("baseName", baseName).Msg("Base created successfully for import")
	}

	// 3. Open file for processing
	f, err := file.Open()
	if err != nil {
		lg.Error().Stack().Err(err).Str("file", file.Filename).Msg("Failed to open CSV file")
		return dto.ImportTableResponse{}, err
	}
	defer f.Close()

	// 2. Parse CSV
	// TODO: Handle other extensions based on file.Filename
	reader := csv.NewReader(f)
	records, err := reader.ReadAll()
	if err != nil {
		lg.Error().Stack().Err(err).Str("file", file.Filename).Msg("Failed to parse CSV file")
		return dto.ImportTableResponse{}, err
	}

	if len(records) < 1 {
		errMsg := "empty csv file"
		lg.Error().Str("file", file.Filename).Msg(errMsg)
		return dto.ImportTableResponse{}, fmt.Errorf("%s", errMsg)
	}

	lg.Info().Str("file", file.Filename).Int("rows", len(records)).Msg("CSV file parsed successfully")

	headers := records[0]
	dataRows := records[1:]

	// 3. Infer Types
	columnTypes := s.inferColumnTypes(headers, dataRows)
	lg.Info().Strs("headers", headers).Strs("columnTypes", columnTypes).Msg("Column types inferred")

	// Store first CSV column header to use as the title column name
	titleColumnName := ""
	if len(headers) > 0 && headers[0] != "" {
		titleColumnName = headers[0]
	}

	// 4. Create Table
	// Keep the original req.Title for the model title, don't override with CSV column name
	lg.Info().Str("tableName", req.Title).Str("schemaName", schemaName).Msg("Creating table with defaults")
	tableResp, err := s.tableService.CreateTableWithDefaults(ctx, req, schemaName)
	if err != nil {
		lg.Error().Stack().Err(err).Str("tableName", req.Title).Str("schemaName", schemaName).Msg("Failed to create table with defaults")
		return dto.ImportTableResponse{}, err
	}
	lg.Info().Str("tableID", tableResp.Model.ID.String()).Msg("Table created successfully")

	// Update the Title column with the first CSV header name
	if titleColumnName != "" {
		titleColumnID := ""
		// Find the Title column ID from the default columns
		for _, col := range tableResp.Columns {
			if col.Title == "Title" {
				titleColumnID = col.ID.String()
				break
			}
		}

		// Update the Title column with the first CSV header name
		if titleColumnID != "" {
			lg.Info().Str("columnID", titleColumnID).Str("newTitle", titleColumnName).Msg("Updating title column name")
			updateColReq := dto.ColumnUpdate{
				Title: &titleColumnName,
			}
			_, err := s.tableService.UpdateColumn(ctx, schemaName, titleColumnID, updateColReq)
			if err != nil {
				lg.Error().Stack().Err(err).Str("columnID", titleColumnID).Str("newTitle", titleColumnName).Msg("Failed to update title column")
				return dto.ImportTableResponse{}, err
			}
			lg.Info().Str("columnID", titleColumnID).Msg("Title column updated successfully")
		}
	}

	// 5. Add Columns
	lg.Info().Int("columnCount", len(headers)-1).Msg("Starting to add columns")
	columnMap := make(map[int]dto.ColumnResponse) // Index -> Column
	systemFieldAdded := false
	for i, header := range headers {
		// Skip first column as it's used for the title field
		if i == 0 {
			continue
		}

		colType := columnTypes[i]
		if colType == "text" && !systemFieldAdded {
			systemFieldAdded = true
		}

		// Skip empty headers
		if header == "" {
			continue
		}

		addColReq := dto.AddColumnRequest{
			ModelID:     tableResp.Model.ID,
			BaseID:      tableResp.Model.BaseID,
			Title:       header,
			Description: "",
			Meta:        map[string]interface{}{},
			UIDT:        colType,
			DT:          colType,
			OrderIndex:  helpers.Float64Ptr(float64(i + 6)), // Start after system columns (0-5)
			Virtual:     helpers.BoolPtr(false),
			System:      helpers.BoolPtr(false),
			CreatedBy:   req.CreatedBy,
		}
		colResp, err := s.tableService.AddColumn(ctx, schemaName, addColReq)
		if err != nil {
			lg.Error().Stack().Err(err).Str("columnTitle", header).Str("columnType", colType).Msg("Failed to add column")
			return dto.ImportTableResponse{}, err
		}
		columnMap[i] = colResp
		lg.Debug().Str("columnTitle", header).Str("columnType", colType).Msg("Column added successfully")
	}
	lg.Info().Int("columnsAdded", len(columnMap)).Msg("All columns added")

	// 6. Insert Data
	lg.Info().Int("recordCount", len(dataRows)).Msg("Starting to insert records")
	newRecords := []map[string]interface{}{}
	now := time.Now().UTC()
	for _, row := range dataRows {
		// Compose a record (map) with all header-column values for this row
		// Note: Do not set 'id' field - let the database auto-generate it (bigint auto-increment)
		record := map[string]interface{}{
			"created_by":         req.CreatedBy,
			"last_modified_by":   req.CreatedBy,
			"created_time":       now,
			"last_modified_time": now,
		}

		for i, cellVal := range row {
			if cellVal == "" {
				continue
			}

			// Map first column to title field
			if i == 0 {
				val := s.convertValue(cellVal, columnTypes[i])
				record["title"] = val
				continue
			}

			colResp, exists := columnMap[i]
			if !exists {
				continue
			}
			val := s.convertValue(cellVal, columnTypes[i])
			record[fmt.Sprintf("\"%s\"", colResp.ColumnName)] = val
		}
		newRecords = append(newRecords, record)
	}
	lg.Info().Int("recordsCreated", len(newRecords)).Msg("Records prepared for insertion")

	batchSize := 50
	totalBatches := (len(newRecords) + batchSize - 1) / batchSize
	lg.Info().Int("batchSize", batchSize).Int("totalBatches", totalBatches).Msg("Starting batch insertion")

	for i := 0; i < len(newRecords); i += batchSize {
		end := i + batchSize
		if end > len(newRecords) {
			end = len(newRecords)
		}
		batch := newRecords[i:end]
		batchNum := (i / batchSize) + 1

		lg.Info().Int("batchNumber", batchNum).Int("batchSize", len(batch)).Msg("Inserting batch")
		_, err := s.tableService.CreateRowsWithRecordsBulk(ctx, schemaName, tableResp.Model.Alias, batch)
		if err != nil {
			lg.Error().Stack().Err(err).Int("batchNumber", batchNum).Int("batchSize", len(batch)).Msg("Failed to insert batch")
			return dto.ImportTableResponse{}, err
		}
		lg.Debug().Int("batchNumber", batchNum).Msg("Batch inserted successfully")
	}
	lg.Info().Msg("All batches inserted successfully")

	// Refresh table response to include new columns and records
	lg.Info().Str("tableID", tableResp.Model.ID.String()).Msg("Refreshing table response")
	finalTableResp, err := s.tableService.GetTableByID(ctx, tableResp.Model.ID.String(), schemaName)
	if err != nil {
		lg.Warn().Stack().Err(err).Str("tableID", tableResp.Model.ID.String()).Msg("Failed to refresh table response, returning cached response")
		return dto.ImportTableResponse{TableResponse: tableResp}, nil
	}

	lg.Info().Str("tableID", finalTableResp.Model.ID.String()).Int("columns", len(finalTableResp.Columns)).Int("records", len(finalTableResp.Records)).Msg("Import completed successfully")
	return dto.ImportTableResponse{TableResponse: finalTableResp}, nil
}

func (s *importService) inferColumnTypes(headers []string, rows [][]string) []string {
	types := make([]string, len(headers))
	for i := range headers {
		types[i] = s.inferType(rows, i)
	}
	return types
}

func (s *importService) inferType(rows [][]string, colIndex int) string {
	isNumber := true
	isDecimal := true
	isBool := true
	isDate := true

	hasData := false
	totalLength := 0
	count := 0

	for _, row := range rows {
		if colIndex >= len(row) {
			continue
		}
		val := row[colIndex]
		if val == "" {
			continue
		}
		hasData = true
		totalLength += len(val)
		count++

		// Check Number (integer or decimal)
		if isNumber || isDecimal {
			if v, err := strconv.ParseInt(val, 10, 64); err != nil {
				isNumber = false
			} else {
				if v > math.MaxInt32 || v < math.MinInt32 {
					isNumber = false
				}
			}
			if _, err := strconv.ParseFloat(val, 64); err != nil {
				isDecimal = false
			}
		}

		// Check Bool
		if isBool {
			lower := strings.ToLower(val)
			if lower != "true" && lower != "false" && lower != "0" && lower != "1" && lower != "yes" && lower != "no" {
				isBool = false
			}
		}

		// Check Date (Simple check)
		if isDate {
			formats := []string{"2006-01-02", "02-01-2006", "2006/01/02", "02/01/2006"}
			parsed := false
			for _, f := range formats {
				if _, err := time.Parse(f, val); err == nil {
					parsed = true
					break
				}
			}
			if !parsed {
				isDate = false
			}
		}
	}

	if !hasData {
		return "text"
	}

	avgLength := 0
	if count > 0 {
		avgLength = totalLength / count
	}

	if isBool {
		return "boolean"
	}
	if isNumber {
		return "number"
	}
	if isDecimal {
		return "decimal"
	}
	if isDate {
		return "date"
	}
	if avgLength > 255 {
		return "longText"
	}
	return "text"
}

func (s *importService) convertValue(val string, typeName string) interface{} {
	switch typeName {
	case "number":
		if v, err := strconv.ParseInt(val, 10, 64); err == nil {
			return v
		}
		// fallback to float if somehow an int wasn't parsed, but float would work
		if v, err := strconv.ParseFloat(val, 64); err == nil {
			return v
		}
	case "decimal":
		if v, err := strconv.ParseFloat(val, 64); err == nil {
			return v
		}
	case "boolean":
		lower := strings.ToLower(val)
		if lower == "true" || lower == "1" || lower == "yes" {
			return true
		}
		return false
	case "date":
		// Return string for date, as DB usually handles it or expects string
		return val
	}
	return val
}

func (s *importService) FetchAiSchema(ctx context.Context, prompt string) (dto.AiTableResponse, error) {
	if prompt == "" {
		return dto.AiTableResponse{}, fmt.Errorf("prompt is required")
	}
	if s.aiServiceURL == "" {
		return dto.AiTableResponse{}, fmt.Errorf("AI service URL is not configured")
	}

	aiURL := s.aiServiceURL + "/extract-schema"
	payload := map[string]string{
		"prompt": prompt,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return dto.AiTableResponse{}, fmt.Errorf("failed to marshal AI request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, aiURL, bytes.NewBuffer(body))
	if err != nil {
		return dto.AiTableResponse{}, fmt.Errorf("failed to create AI request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return dto.AiTableResponse{}, fmt.Errorf("failed to call AI service: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return dto.AiTableResponse{}, fmt.Errorf("AI service returned status %d", resp.StatusCode)
	}

	var aiResponse dto.AiTableResponse
	if err := json.NewDecoder(resp.Body).Decode(&aiResponse); err != nil {
		return dto.AiTableResponse{}, fmt.Errorf("failed to parse AI response: %w", err)
	}

	if len(aiResponse.Tables) == 0 {
		return dto.AiTableResponse{}, fmt.Errorf("no tables found in AI response")
	}

	return aiResponse, nil
}

func (s *importService) FetchAiBaseSchema(ctx context.Context, prompt string) (dto.AiBaseResponse, error) {
	if prompt == "" {
		return dto.AiBaseResponse{}, fmt.Errorf("prompt is required")
	}
	if s.aiServiceURL == "" {
		return dto.AiBaseResponse{}, fmt.Errorf("AI service URL is not configured")
	}

	aiURL := s.aiServiceURL + "/extract-schema-multiple"
	payload := map[string]string{
		"prompt": prompt,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return dto.AiBaseResponse{}, fmt.Errorf("failed to marshal AI request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, aiURL, bytes.NewBuffer(body))
	if err != nil {
		return dto.AiBaseResponse{}, fmt.Errorf("failed to create AI request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return dto.AiBaseResponse{}, fmt.Errorf("failed to call AI service: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return dto.AiBaseResponse{}, fmt.Errorf("AI service returned status %d", resp.StatusCode)
	}

	var aiResponse dto.AiBaseResponse
	if err := json.NewDecoder(resp.Body).Decode(&aiResponse); err != nil {
		return dto.AiBaseResponse{}, fmt.Errorf("failed to parse AI response: %w", err)
	}

	if len(aiResponse.Tables) == 0 {
		return dto.AiBaseResponse{}, fmt.Errorf("no tables found in AI response")
	}

	return aiResponse, nil
}

func (s *importService) ApplyAiSchema(ctx context.Context, schemaName string, req dto.CreateTableRequest, aiResponse dto.AiTableResponse, sample bool, rows int) (dto.ImportTableResponse, error) {
	if req.BaseID == "" || req.WorkspaceID == "" {
		return dto.ImportTableResponse{}, fmt.Errorf("base_id and workspace_id are required")
	}

	if len(aiResponse.Tables) == 0 {
		return dto.ImportTableResponse{}, fmt.Errorf("no tables found in AI response")
	}

	// Process the first table
	aiTable := aiResponse.Tables[0]

	// Create table request with the name from AI response
	createTableReq := dto.CreateTableRequest{
		BaseID:      req.BaseID,
		WorkspaceID: req.WorkspaceID,
		Title:       aiTable.Name,
		Description: req.Description,
		OrderIndex:  req.OrderIndex,
		CreatedBy:   req.CreatedBy,
	}

	// Create Table
	tableResp, err := s.tableService.CreateTableWithDefaults(ctx, createTableReq, schemaName)
	if err != nil {
		return dto.ImportTableResponse{}, fmt.Errorf("failed to create table: %w", err)
	}

	// Add Columns for each field (skip duplicates)
	for i, field := range aiTable.Fields {
		if field.Name == "title" {
			continue
		}
		// Map AI type to UIDT/DT
		colType := s.mapAiTypeToUidt(field.Type)

		// Handle constraints - use empty map if nil
		meta := field.Meta

		if meta == nil {
			meta = map[string]interface{}{}
		}

		addColReq := dto.AddColumnRequest{
			ModelID:     tableResp.Model.ID,
			BaseID:      tableResp.Model.BaseID,
			Title:       field.Name,
			Description: "",
			Meta:        meta,
			UIDT:        colType,
			DT:          colType,
			OrderIndex:  helpers.Float64Ptr(float64(i + 6)), // Start after system columns (0-5)
			Virtual:     helpers.BoolPtr(false),
			System:      helpers.BoolPtr(false),
			CreatedBy:   req.CreatedBy,
		}

		colResp, err := s.tableService.AddColumn(ctx, schemaName, addColReq)
		if err != nil {
			return dto.ImportTableResponse{}, fmt.Errorf("failed to add column %s: %w", field.Name, err)
		}
		tableResp.Columns = append(tableResp.Columns, colResp)
	}

	// If sample data requested, call AI CSV service and insert data
	if sample {
		if rows <= 0 {
			rows = 10
		}

		csvURL := s.aiServiceURL + "/extract-schema-csv"

		payload := map[string]interface{}{
			"table":     aiTable,
			"row_count": rows,
		}

		body, err := json.Marshal(payload)
		if err != nil {
			return dto.ImportTableResponse{}, fmt.Errorf("failed to marshal AI CSV request: %w", err)
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, csvURL, bytes.NewBuffer(body))
		if err != nil {
			return dto.ImportTableResponse{}, fmt.Errorf("failed to create AI CSV request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := s.httpClient.Do(httpReq)
		if err != nil {
			return dto.ImportTableResponse{}, fmt.Errorf("failed to call AI CSV service: %w", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return dto.ImportTableResponse{}, fmt.Errorf("AI CSV service returned status %d", resp.StatusCode)
		}

		// Read CSV content
		csvData, err := io.ReadAll(resp.Body)
		if err != nil {
			return dto.ImportTableResponse{}, fmt.Errorf("failed to read AI CSV response: %w", err)
		}

		// Parse CSV and insert rows into the created table
		reader := csv.NewReader(bytes.NewReader(csvData))
		records, err := reader.ReadAll()
		if err != nil {
			return dto.ImportTableResponse{}, fmt.Errorf("failed to parse AI CSV data: %w", err)
		}

		if len(records) < 1 {
			return dto.ImportTableResponse{}, fmt.Errorf("AI CSV returned empty data")
		}

		headers := records[0]
		dataRows := records[1:]

		// Map headers to existing columns (trim and compare case-insensitive)
		columnMap := make(map[int]dto.ColumnResponse)

		// find column by title
		for i, h := range headers {
			hh := strings.TrimSpace(h)
			for _, col := range tableResp.Columns {
				if strings.EqualFold(strings.TrimSpace(col.Title), hh) {
					columnMap[i] = col
					break
				}
			}
		}

		if len(columnMap) == 0 {
			dataRows = records

			for idx, field := range aiTable.Fields {
				fname := strings.TrimSpace(field.Name)
				for _, col := range tableResp.Columns {
					if strings.EqualFold(strings.TrimSpace(col.Title), fname) {
						columnMap[idx] = col
						break
					}
				}
			}
		}

		newRecords := []map[string]interface{}{}
		for _, row := range dataRows {
			record := map[string]interface{}{
				"created_by":         req.CreatedBy,
				"last_modified_by":   req.CreatedBy,
				"created_time":       time.Now().UTC(),
				"last_modified_time": time.Now().UTC(),
			}

			for i, cellVal := range row {
				cellVal = strings.TrimSpace(cellVal)
				if cellVal == "" {
					continue
				}
				colResp, exists := columnMap[i]
				if !exists {
					continue
				}
				// Use type from AI table fields
				typeName := "text"
				if i < len(aiTable.Fields) {
					typeName = s.mapAiTypeToUidt(aiTable.Fields[i].Type)
				}
				val := s.convertValue(cellVal, typeName)
				record[fmt.Sprintf("\"%s\"", colResp.ColumnName)] = val
			}
			newRecords = append(newRecords, record)
		}

		batchSize := 50
		for i := 0; i < len(newRecords); i += batchSize {
			end := i + batchSize
			if end > len(newRecords) {
				end = len(newRecords)
			}
			batch := newRecords[i:end]
			if _, err := s.tableService.CreateRowsWithRecordsBulk(ctx, schemaName, tableResp.Model.Alias, batch); err != nil {
				return dto.ImportTableResponse{}, fmt.Errorf("failed to insert sample rows: %w", err)
			}
		}

	}

	// get table response to include new columns and, if any, records
	finalTableResp, err := s.tableService.GetTableByID(ctx, tableResp.Model.ID.String(), schemaName)
	if err != nil {
		return dto.ImportTableResponse{TableResponse: tableResp}, nil
	}

	return dto.ImportTableResponse{TableResponse: finalTableResp}, nil
}

func (s *importService) ApplyAiBaseSchema(ctx context.Context, schemaName string, req dto.CreateTableRequest, aiResponse dto.AiBaseResponse, sample bool, rows int) (dto.ImportBaseResponse, error) {
	if aiResponse.Relations == nil {
		aiResponse.Relations = []dto.Relation{}
	}

	if b, err := json.MarshalIndent(aiResponse, "", "  "); err == nil {
		fmt.Println("aiResponse----->", string(b))
	} else {
		fmt.Println("aiResponse----->", aiResponse)
	}

	if req.BaseID == "" || req.WorkspaceID == "" {
		return dto.ImportBaseResponse{}, fmt.Errorf("base_id and workspace_id are required")
	}
	if len(aiResponse.Tables) == 0 {
		return dto.ImportBaseResponse{}, fmt.Errorf("no tables found in AI response")
	}

	for _, t := range aiResponse.Tables {
		aiTableResp := dto.AiTableResponse{Tables: []dto.AiTable{t}}
		if _, err := s.ApplyAiSchema(ctx, schemaName, req, aiTableResp, sample, rows); err != nil {
			return dto.ImportBaseResponse{}, err
		}
	}

	if len(aiResponse.Relations) > 0 {
		baseUUID, err := uuid.Parse(req.BaseID)
		if err != nil {
			return dto.ImportBaseResponse{}, fmt.Errorf("invalid base_id: %w", err)
		}

		models, err := s.tableService.GetModelByBaseID(ctx, schemaName, req.BaseID)
		if err != nil {
			return dto.ImportBaseResponse{}, err
		}

		modelByName := make(map[string]dto.TableResponse, len(models))
		for _, m := range models {
			modelByName[strings.ToLower(strings.TrimSpace(m.Model.Title))] = m
			modelByName[strings.ToLower(strings.TrimSpace(m.Model.Alias))] = m
		}

		for _, rel := range aiResponse.Relations {
			srcName := strings.ToLower(strings.TrimSpace(rel.SourceTable))
			trgName := strings.ToLower(strings.TrimSpace(rel.TargetTable))

			srcTable, ok1 := modelByName[srcName]
			trgTable, ok2 := modelByName[trgName]
			if !ok1 || !ok2 {
				return dto.ImportBaseResponse{}, fmt.Errorf("relation references unknown tables: %s -> %s", rel.SourceTable, rel.TargetTable)
			}

			existingCols, err := s.tableService.GetColumnsByModelID(ctx, schemaName, srcTable.Model.ID.String())
			if err != nil {
				return dto.ImportBaseResponse{}, err
			}
			orderIndex := helpers.Float64Ptr(float64(len(existingCols) + 1))

			meta := map[string]interface{}{
				"relation": map[string]interface{}{
					"with": trgTable.Model.ID.String(),
					"type": rel.Type,
				},
			}

			linkReq := dto.AddColumnRequest{
				ModelID:     srcTable.Model.ID,
				BaseID:      baseUUID,
				Title:       trgTable.Model.Title,
				Description: "",
				Meta:        meta,
				UIDT:        "links",
				DT:          "links",
				OrderIndex:  orderIndex,
				Virtual:     helpers.BoolPtr(false),
				System:      helpers.BoolPtr(false),
				CreatedBy:   req.CreatedBy,
			}

			if _, err := s.tableService.AddColumn(ctx, schemaName, linkReq); err != nil {
				return dto.ImportBaseResponse{}, err
			}
		}
	}

	return dto.ImportBaseResponse{}, nil
}

// mapAiTypeToUidt maps AI field types to UIDT/DT types
func (s *importService) mapAiTypeToUidt(aiType string) string {
	switch strings.ToLower(aiType) {
	case "text":
		return "text"

	case "longtext":
		return "longText"

	case "number":
		return "number"

	case "decimal":
		return "decimal"

	case "boolean", "bool":
		return "boolean"

	case "currency":
		return "currency"

	case "percent":
		return "percent"

	case "duration":
		return "duration"

	case "year":
		return "year"

	case "date":
		return "date"

	case "datetime":
		return "datetime"

	case "time":
		return "time"

	case "email":
		return "email"

	case "phone", "phonenumber":
		return "phoneNumber"

	case "url":
		return "url"

	case "rating":
		return "rating"

	case "select":
		return "select"

	case "multiselect":
		return "multiSelect"

	case "json":
		return "json"

	case "links":
		return "links"

	default:
		return "text"
	}
}
