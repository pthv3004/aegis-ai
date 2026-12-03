package config

import "os"

type Config struct {
	MigratorDBURL     string
	AppDBURL          string
	RedisAddr         string
	TemporalAddr      string
	TemporalTaskQueue string
	HTTPAddr          string
	GatewayAddr       string
	ControlAddr       string
	AdminToken        string
	JWTSecret         string
	OpenAIBaseURL     string
	OpenAIAPIKey      string
	AnthropicBaseURL  string
	AnthropicAPIKey   string
	GeminiBaseURL     string
	GeminiAPIKey      string
	OllamaBaseURL     string
	EmbedderModel     string
}

func Load() Config {
	return Config{
		MigratorDBURL:     getEnv("MIGRATOR_DATABASE_URL", "postgres://aegis_migrator:dev_migrator_pw@localhost:5436/aegis_ai?sslmode=disable"),
		AppDBURL:          getEnv("APP_DATABASE_URL", "postgres://aegis_app:dev_app_pw@localhost:5436/aegis_ai?sslmode=disable"),
		RedisAddr:         getEnv("REDIS_ADDR", "localhost:6380"),
		TemporalAddr:      getEnv("TEMPORAL_ADDRESS", "localhost:7234"),
		TemporalTaskQueue: getEnv("TEMPORAL_TASK_QUEUE", "aegis-tool-approval-queue"),
		HTTPAddr:          getEnv("HTTP_ADDR", ":8090"),
		GatewayAddr:       getEnv("GATEWAY_ADDR", ":8090"),
		ControlAddr:       getEnv("CONTROL_ADDR", ":8091"),
		AdminToken:        getEnv("ADMIN_TOKEN", "aegis-secops-admin-dev"),
		JWTSecret:         getEnv("AEGIS_JWT_SECRET", "aegis-dev-jwt-secret-change-in-prod"),
		OpenAIBaseURL:     getEnv("OPENAI_BASE_URL", "https://api.openai.com/v1"),
		OpenAIAPIKey:      os.Getenv("OPENAI_API_KEY"),
		AnthropicBaseURL:  getEnv("ANTHROPIC_BASE_URL", "https://api.anthropic.com"),
		AnthropicAPIKey:   os.Getenv("ANTHROPIC_API_KEY"),
		GeminiBaseURL:     getEnv("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com"),
		GeminiAPIKey:      os.Getenv("GEMINI_API_KEY"),
		OllamaBaseURL:     getEnv("OLLAMA_BASE_URL", "http://localhost:11434/v1"),
		EmbedderModel:     getEnv("EMBEDDER_MODEL", "nomic-embed-text"),
	}
}

func getEnv(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
