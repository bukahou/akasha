package integration_test

import (
	"os"
	"testing"

	"github.com/bukahou/akasha/internal/storage/storagetest"
)

func TestMain(m *testing.M) { os.Exit(storagetest.Main(m)) }
