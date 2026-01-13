package interfaces

import (
	"context"
	"mime/multipart"
	"serenibase/internal/dto"
)

type ImportService interface {
	Import(ctx context.Context, schemaName string, req dto.CreateTableRequest, file *multipart.FileHeader) (dto.ImportTableResponse, error)
	FetchAiSchema(ctx context.Context, prompt string) (dto.AiTableResponse, error)
	FetchAiBaseSchema(ctx context.Context, prompt string) (dto.AiBaseResponse, error)
	ApplyAiSchema(ctx context.Context, schemaName string, req dto.CreateTableRequest, aiResponse dto.AiTableResponse, sample bool, rows int) (dto.ImportTableResponse, error)
	ApplyAiBaseSchema(ctx context.Context, schemaName string, req dto.CreateTableRequest, aiResponse dto.AiBaseResponse, sample bool, rows int) (dto.ImportBaseResponse, error)
}
