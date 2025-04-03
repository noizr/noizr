package logger

import (
	"encoding/json"
	"fmt"
	"github.com/sirupsen/logrus"
	"os"
)

// Logger is the application's logger instance
var Logger = logrus.New()

// Initialize sets up the application logger
func Initialize(level string) {
	Logger.SetOutput(os.Stdout)
	Logger.SetFormatter(&logrus.JSONFormatter{})
	
	switch level {
	case "debug":
		Logger.SetLevel(logrus.DebugLevel)
	case "info":
		Logger.SetLevel(logrus.InfoLevel)
	case "warn":
		Logger.SetLevel(logrus.WarnLevel)
	case "error":
		Logger.SetLevel(logrus.ErrorLevel)
	default:
		Logger.SetLevel(logrus.InfoLevel)
	}
}

// Level helpers ------------------------------------------------------
func IsDebug() bool { return Logger.Level == logrus.DebugLevel }
func IsInfo()  bool { return Logger.Level >= logrus.InfoLevel }

// If callers really need the raw Level:
type Level = logrus.Level   // re-export

// Pretty-print helpers ----------------------------------------------
func DebugJSON(msg string, data interface{}) {
	if IsDebug() {
		jsonData, err := json.MarshalIndent(data, "", "  ")
		if err != nil {
			Logger.Errorf("Failed to marshal JSON for logging: %v", err)
			return
		}
		
		Logger.Debug(fmt.Sprintf("%s\n%s", msg, string(jsonData)))
	}
}

func InfoJSON(msg string, data interface{}) {
	if IsInfo() {
		jsonData, err := json.MarshalIndent(data, "", "  ")
		if err != nil {
			Logger.Errorf("Failed to marshal JSON for logging: %v", err)
			return
		}
		
		Logger.Info(fmt.Sprintf("%s\n%s", msg, string(jsonData)))
	}
} 