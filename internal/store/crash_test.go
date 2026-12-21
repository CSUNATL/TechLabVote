package store

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

// crashDirectoryVariable tells a copy of the test program to act as the process
// that will be killed, and which directory to write to.
const crashDirectoryVariable = "STORE_CRASH_TEST_DIRECTORY"

// counter is the value written repeatedly by the process that will be killed.
type counter struct {
	Count int
}

// TestAcknowledgedWritesSurviveKill repeatedly kills a process that is writing
// without pause, then checks that every write it reported complete is present.
// It covers a crash of the program; loss of power cannot be simulated here and
// relies on the fsync calls in replaceFile.
func TestAcknowledgedWritesSurviveKill(t *testing.T) {
	directory := newDataDirectory(t)
	for round := range 10 {
		lastReported := killWriterAfter(t, directory, 5+round)

		store, err := Open(directory, testKey(1))
		if err != nil {
			t.Fatalf("reopen after kill: %v", err)
		}
		var stored counter
		if err := store.ReadJSON(testName, &stored); err != nil {
			t.Errorf("read after kill: %v", err)
		}
		if stored.Count < lastReported {
			t.Errorf("stored count is %d, but %d was reported complete", stored.Count, lastReported)
		}
		store.Close()
	}
}

// killWriterAfter starts the writing process, kills it once it has reported the
// given number of writes, and returns the last count it reported.
func killWriterAfter(t *testing.T, directory string, writes int) int {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestCrashWriterProcess$")
	command.Env = append(os.Environ(), crashDirectoryVariable+"="+directory)
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}

	lastReported := 0
	reports := bufio.NewScanner(output)
	for reported := 0; reports.Scan(); {
		count, err := strconv.Atoi(reports.Text())
		if err != nil {
			t.Errorf("writing process failed: %s", reports.Text())
			break
		}
		lastReported = count
		if reported++; reported == writes {
			// Reports already in the pipe are still read after the kill.
			command.Process.Kill()
		}
	}
	command.Process.Kill()
	command.Wait()
	if lastReported == 0 {
		t.Fatal("writing process reported no writes")
	}
	return lastReported
}

// TestCrashWriterProcess is not a test of its own. It is the body of the process
// started by killWriterAfter, and continues counting from the stored value.
func TestCrashWriterProcess(t *testing.T) {
	directory := os.Getenv(crashDirectoryVariable)
	if directory == "" {
		t.Skip("runs only as a subprocess of TestAcknowledgedWritesSurviveKill")
	}
	store, err := Open(directory, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	var current counter
	// Absent on the first round, in which case counting starts from zero.
	_ = store.ReadJSON(testName, &current)
	for {
		current.Count++
		if err := store.WriteJSON(testName, current); err != nil {
			t.Fatal(err)
		}
		fmt.Println(current.Count)
	}
}
