package conf

// Slider environment variables
const (

	// Slider ENV VARS
	SliderHomeEnvVar    = "S_HOME"
	SliderCertJarEnvVar = "S_CERT_JAR"

	// Console ENV VARS

	// Position console shells in (0,0) if "true"
	SliderAlignConsoleShellEnvVar = "S_ALIGN_CONSOLE_SHELL"

	// SSH MESSAGE ENV VARS

	// Use alternate shell if "true"
	SliderAltShellEnvVar = "S_ALT_SHELL"
	// Use advanced interactive shell if "true"
	SliderAdvShellEnvVar = "S_ADV_SHELL"
	// Request PTY for exec if "true"
	SliderExecPtyEnvVar = "S_EXEC_PTY"
	// Close environment variables if "true"
	SliderCloserEnvVar = "S_ENV_CLOSER"
	// Initial working directory for shell channels
	SliderCwdEnvVar = "S_CWD"
	// Enable opt-in OSC 133 / OSC 7 shell integration if "true" or "1"
	SliderShellIntegrationEnvVar = "S_SHELL_INTEGRATION"
)
