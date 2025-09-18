package anchore

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/anchore/harbor-scanner-adapter/pkg/model/harbor"
)

func TestMemoryResultStore_HasResult(t *testing.T) {
	type fields struct {
		Results map[string]VulnerabilityResult
	}
	type args struct {
		scanID string
	}
	tests := []struct {
		name   string
		fields fields
		args   args
		want   bool
	}{
		{
			name:   "result found and scan complete",
			fields: fields{Results: map[string]VulnerabilityResult{"test1": {ScanID: "test1", IsComplete: true}}},
			args:   args{"test1"},
			want:   true,
		},
		{
			name:   "result found and scan incomplete",
			fields: fields{Results: map[string]VulnerabilityResult{"test1": {ScanID: "test1", IsComplete: false}}},
			args:   args{"test1"},
			want:   false,
		},
		{
			name:   "result not found",
			fields: fields{Results: map[string]VulnerabilityResult{}},
			args:   args{"test1"},
			want:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := MemoryResultStore{
				Results: tt.fields.Results,
			}
			got := m.HasResult(tt.args.scanID)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestMemoryResultStore_PopResult(t *testing.T) {
	type fields struct {
		Results map[string]VulnerabilityResult
	}
	type args struct {
		scanID string
	}
	tests := []struct {
		name                              string
		fields                            fields
		args                              args
		want                              VulnerabilityResult
		want1                             bool
		expectedResultStoreAfterPopResult fields
	}{
		{
			name: "result found and scan complete",
			fields: fields{
				Results: map[string]VulnerabilityResult{"test1": {ScanID: "test1", IsComplete: true}},
			},
			args:                              args{"test1"},
			want:                              VulnerabilityResult{ScanID: "test1", IsComplete: true},
			want1:                             true,
			expectedResultStoreAfterPopResult: fields{Results: map[string]VulnerabilityResult{}},
		},
		{
			name: "result not found",
			fields: fields{
				Results: map[string]VulnerabilityResult{},
			},
			args:                              args{"test1"},
			want:                              VulnerabilityResult{},
			want1:                             false,
			expectedResultStoreAfterPopResult: fields{Results: map[string]VulnerabilityResult{}},
		},
		{
			name: "result found and scan incomplete",
			fields: fields{
				Results: map[string]VulnerabilityResult{"test1": {ScanID: "test1", IsComplete: false}},
			},
			args:  args{"test1"},
			want:  VulnerabilityResult{ScanID: "test1", IsComplete: false},
			want1: true,
			expectedResultStoreAfterPopResult: fields{
				Results: map[string]VulnerabilityResult{"test1": {ScanID: "test1", IsComplete: false}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := MemoryResultStore{
				Results: tt.fields.Results,
			}
			got, got1 := m.PopResult(tt.args.scanID)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.want1, got1)
			assert.Equal(t, tt.expectedResultStoreAfterPopResult.Results, m.Results)
		})
	}
}

func TestMemoryResultStore_RequestResult(t *testing.T) {
	type fields struct {
		Results map[string]VulnerabilityResult
	}
	type args struct {
		scanID  string
		buildFn func() (*harbor.VulnerabilityReport, error)
	}
	resultStore = &MemoryResultStore{Results: make(map[string]VulnerabilityResult, 1000)}
	resultChannel = make(chan VulnerabilityResult)
	testTime := time.Now()
	tests := []struct {
		name                  string
		fields                fields
		args                  args
		want                  VulnerabilityResult
		wantErr               bool
		wantResponseOnChannel bool
		wantChannelResult     VulnerabilityResult
	}{
		{
			name: "result found and scan complete",
			fields: fields{Results: map[string]VulnerabilityResult{
				"test1": {
					ScanID:                "test1",
					ScanCreated:           true,
					AnalysisComplete:      true,
					ReportBuildInProgress: true,
					IsComplete:            true,
					Result: &harbor.VulnerabilityReport{
						GeneratedAt: testTime,
						Artifact: harbor.Artifact{
							Repository: "test",
							Digest:     "testdigest",
							Tag:        "1.0.0",
						},
						Scanner: harbor.Scanner{
							Name:    "testScanner",
							Vendor:  "vendor1",
							Version: "1.0.0",
						},
						Severity: harbor.SevCritical,
						Vulnerabilities: []harbor.VulnerableItem{
							{
								ID:          "CVE-1234",
								Severity:    harbor.SevCritical,
								Pkg:         "testPkg",
								Version:     "1.0.0",
								Description: "testDescription",
								Links:       []string{"testLink"},
								Fixed:       "1.0.1",
							},
						},
					},
				},
			}},
			args: args{
				scanID: "test1",
				buildFn: func() (*harbor.VulnerabilityReport, error) {
					return &harbor.VulnerabilityReport{}, nil
				},
			},
			want: VulnerabilityResult{
				ScanID:                "test1",
				ScanCreated:           true,
				ReportBuildInProgress: true,
				IsComplete:            true,
				AnalysisComplete:      true,
				Result: &harbor.VulnerabilityReport{
					GeneratedAt: testTime,
					Artifact: harbor.Artifact{
						Repository: "test",
						Digest:     "testdigest",
						Tag:        "1.0.0",
					},
					Scanner: harbor.Scanner{
						Name:    "testScanner",
						Vendor:  "vendor1",
						Version: "1.0.0",
					},
					Severity: harbor.SevCritical,
					Vulnerabilities: []harbor.VulnerableItem{
						{
							ID:          "CVE-1234",
							Severity:    harbor.SevCritical,
							Pkg:         "testPkg",
							Version:     "1.0.0",
							Description: "testDescription",
							Links:       []string{"testLink"},
							Fixed:       "1.0.1",
						},
					},
				},
			},
			wantResponseOnChannel: false,
		},
		{
			name: "result found and scan incomplete",
			fields: fields{Results: map[string]VulnerabilityResult{
				"test1": {
					ScanID:      "test1",
					ScanCreated: false,
					IsComplete:  false,
				},
			}},
			args: args{
				scanID: "test1",
				buildFn: func() (*harbor.VulnerabilityReport, error) {
					return &harbor.VulnerabilityReport{}, nil
				},
			},
			want: VulnerabilityResult{
				ScanID:      "test1",
				ScanCreated: false,
				IsComplete:  false,
				Result:      nil,
			},
			wantResponseOnChannel: false,
		},
		{
			name: "error in build function",
			fields: fields{Results: map[string]VulnerabilityResult{
				"test1": {
					ScanID:                "test1",
					AnalysisComplete:      true,
					ScanCreated:           true,
					ReportBuildInProgress: false,
				},
			}},
			args: args{
				scanID: "test1",
				buildFn: func() (*harbor.VulnerabilityReport, error) {
					return &harbor.VulnerabilityReport{}, fmt.Errorf("test error")
				},
			},
			want: VulnerabilityResult{
				ScanID:                "test1",
				ScanCreated:           true,
				AnalysisComplete:      true,
				ReportBuildInProgress: true,
				IsComplete:            false,
				Result:                nil,
			},
			wantResponseOnChannel: true,
			wantErr:               true,
			wantChannelResult: VulnerabilityResult{
				ScanID:                "test1",
				ScanCreated:           true,
				AnalysisComplete:      true,
				ReportBuildInProgress: true,
				IsComplete:            true,
				Result:                nil,
				Error:                 fmt.Errorf("test error"),
			},
		},
		{
			name: "result not in progress so start it",
			fields: fields{Results: map[string]VulnerabilityResult{
				"test1": {
					ScanID:                "test1",
					ScanCreated:           true,
					AnalysisComplete:      true,
					ReportBuildInProgress: false,
				},
			}},
			args: args{
				scanID: "test1",
				buildFn: func() (*harbor.VulnerabilityReport, error) {
					return &harbor.VulnerabilityReport{
						GeneratedAt: testTime,
						Artifact: harbor.Artifact{
							Repository: "test",
							Digest:     "testdigest",
							Tag:        "1.0.0",
						},
						Scanner: harbor.Scanner{
							Name:    "testScanner",
							Vendor:  "vendor1",
							Version: "1.0.0",
						},
						Severity: harbor.SevCritical,
						Vulnerabilities: []harbor.VulnerableItem{
							{
								ID:          "CVE-1234",
								Severity:    harbor.SevCritical,
								Pkg:         "testPkg",
								Version:     "1.0.0",
								Description: "testDescription",
								Links:       []string{"testLink"},
								Fixed:       "1.0.1",
							},
						},
					}, nil
				},
			},
			want: VulnerabilityResult{
				ScanID:                "test1",
				ScanCreated:           true,
				AnalysisComplete:      true,
				ReportBuildInProgress: true,
				IsComplete:            false,
				Result:                nil,
				Error:                 fmt.Errorf("result not ready"),
			},
			wantResponseOnChannel: true,
			wantErr:               true,
			wantChannelResult: VulnerabilityResult{
				ScanID:                "test1",
				ScanCreated:           true,
				AnalysisComplete:      true,
				ReportBuildInProgress: true,
				IsComplete:            true,
				Result: &harbor.VulnerabilityReport{
					GeneratedAt: testTime,
					Artifact: harbor.Artifact{
						Repository: "test",
						Digest:     "testdigest",
						Tag:        "1.0.0",
					},
					Scanner: harbor.Scanner{
						Name:    "testScanner",
						Vendor:  "vendor1",
						Version: "1.0.0",
					},
					Severity: harbor.SevCritical,
					Vulnerabilities: []harbor.VulnerableItem{
						{
							ID:          "CVE-1234",
							Severity:    harbor.SevCritical,
							Pkg:         "testPkg",
							Version:     "1.0.0",
							Description: "testDescription",
							Links:       []string{"testLink"},
							Fixed:       "1.0.1",
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := MemoryResultStore{
				Results: tt.fields.Results,
			}
			got := m.RequestResult(tt.args.scanID, tt.args.buildFn)
			if tt.wantErr {
				assert.Error(t, got.Error)
			} else {
				assert.NoError(t, got.Error)
				assert.Equal(t, tt.want, got)
			}
			if tt.wantResponseOnChannel {
				assert.Equal(t, tt.wantChannelResult, <-resultChannel)
			}
		})
	}
}

func TestMemoryResultStore_GetResult(t *testing.T) {
	type fields struct {
		Results map[string]VulnerabilityResult
	}
	type args struct {
		scanID string
	}
	tests := []struct {
		name           string
		fields         fields
		args           args
		want           VulnerabilityResult
		expectedResult bool
	}{
		{
			name:           "result found",
			fields:         fields{Results: map[string]VulnerabilityResult{"test1": {ScanID: "test1"}}},
			args:           args{"test1"},
			want:           VulnerabilityResult{ScanID: "test1"},
			expectedResult: true,
		},
		{
			name:           "no result found",
			fields:         fields{Results: map[string]VulnerabilityResult{}},
			args:           args{"test1"},
			want:           VulnerabilityResult{},
			expectedResult: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &MemoryResultStore{
				Results: tt.fields.Results,
			}
			got, ok := m.GetResult(tt.args.scanID)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.expectedResult, ok)
		})
	}
}

// Test RequestAnalysisStatus with 404 error from GetImage
func TestMemoryResultStore_RequestAnalysisStatus_404Error(t *testing.T) {
	resultStore = &MemoryResultStore{Results: make(map[string]VulnerabilityResult, 1000)}
	resultChannel = make(chan VulnerabilityResult, 10) // Buffered channel for testing

	tests := []struct {
		name                  string
		initialResult         VulnerabilityResult
		buildFnError          error
		expectedImmediate     VulnerabilityResult
		expectedChannelResult VulnerabilityResult
		expectChannelResult   bool
	}{
		{
			name: "404 error from GetImage marks scan as failed",
			initialResult: VulnerabilityResult{
				ScanID:           "test404",
				ScanCreated:      true,
				AnalysisComplete: false,
			},
			buildFnError: fmt.Errorf("not found"), // This is what GetImage returns on 404
			expectedImmediate: VulnerabilityResult{
				ScanID:           "test404",
				ScanCreated:      true,
				AnalysisComplete: false,
				Error:            fmt.Errorf("image analysis not ready"),
			},
			expectedChannelResult: VulnerabilityResult{
				ScanID:                "test404",
				ScanCreated:           true,
				AnalysisComplete:      false,
				ReportBuildInProgress: false,
				IsComplete:            true, // Should be marked as complete (failed) on 404
				Result:                nil,
				Error:                 fmt.Errorf("not found"),
			},
			expectChannelResult: true,
		},
		{
			name: "generic error from GetImage marks scan as failed",
			initialResult: VulnerabilityResult{
				ScanID:           "testGenericError",
				ScanCreated:      true,
				AnalysisComplete: false,
			},
			buildFnError: fmt.Errorf("internal server error"),
			expectedImmediate: VulnerabilityResult{
				ScanID:           "testGenericError",
				ScanCreated:      true,
				AnalysisComplete: false,
				Error:            fmt.Errorf("image analysis not ready"),
			},
			expectedChannelResult: VulnerabilityResult{
				ScanID:                "testGenericError",
				ScanCreated:           true,
				AnalysisComplete:      false,
				ReportBuildInProgress: false,
				IsComplete:            true, // Should be marked as complete (failed) on any error
				Result:                nil,
				Error:                 fmt.Errorf("internal server error"),
			},
			expectChannelResult: true,
		},
		{
			name: "successful analysis check",
			initialResult: VulnerabilityResult{
				ScanID:           "testSuccess",
				ScanCreated:      true,
				AnalysisComplete: false,
			},
			buildFnError: nil,
			expectedImmediate: VulnerabilityResult{
				ScanID:           "testSuccess",
				ScanCreated:      true,
				AnalysisComplete: false,
				Error:            fmt.Errorf("image analysis not ready"),
			},
			expectedChannelResult: VulnerabilityResult{
				ScanID:                "testSuccess",
				ScanCreated:           true,
				AnalysisComplete:      true, // buildFn returns true for analysis complete
				ReportBuildInProgress: false,
				IsComplete:            false, // Should not be marked complete on success
				Result:                nil,
				Error:                 nil,
			},
			expectChannelResult: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Clear the result store
			store := &MemoryResultStore{Results: make(map[string]VulnerabilityResult)}

			// Add initial result
			store.Results[tt.initialResult.ScanID] = tt.initialResult

			// Create build function that simulates GetImage behavior
			buildFn := func() (bool, error) {
				if tt.buildFnError != nil {
					return false, tt.buildFnError
				}
				return true, nil // Analysis complete
			}

			// Call RequestAnalysisStatus
			result := store.RequestAnalysisStatus(tt.initialResult.ScanID, buildFn)

			// Verify immediate response
			assert.Equal(t, tt.expectedImmediate.ScanID, result.ScanID)
			assert.Equal(t, tt.expectedImmediate.ScanCreated, result.ScanCreated)
			assert.Equal(t, tt.expectedImmediate.AnalysisComplete, result.AnalysisComplete)
			if tt.expectedImmediate.Error != nil {
				assert.Error(t, result.Error)
				assert.Contains(t, result.Error.Error(), "image analysis not ready")
			}

			// Wait for channel result if expected
			if tt.expectChannelResult {
				select {
				case channelResult := <-resultChannel:
					assert.Equal(t, tt.expectedChannelResult.ScanID, channelResult.ScanID)
					assert.Equal(t, tt.expectedChannelResult.ScanCreated, channelResult.ScanCreated)
					assert.Equal(t, tt.expectedChannelResult.AnalysisComplete, channelResult.AnalysisComplete)
					assert.Equal(t, tt.expectedChannelResult.ReportBuildInProgress, channelResult.ReportBuildInProgress)
					assert.Equal(t, tt.expectedChannelResult.IsComplete, channelResult.IsComplete)
					assert.Equal(t, tt.expectedChannelResult.Result, channelResult.Result)

					if tt.expectedChannelResult.Error != nil {
						assert.Error(t, channelResult.Error)
						assert.Equal(t, tt.expectedChannelResult.Error.Error(), channelResult.Error.Error())
					} else {
						assert.NoError(t, channelResult.Error)
					}
				case <-time.After(1 * time.Second):
					t.Fatal("Expected result on channel but got timeout")
				}
			}
		})
	}
}

// Test RequestCreateScan with 404 error
func TestMemoryResultStore_RequestCreateScan_404Error(t *testing.T) {
	tests := []struct {
		name                  string
		scanID                string
		buildFnError          error
		expectedChannelResult VulnerabilityResult
	}{
		{
			name:         "404 error during scan creation marks as failed",
			scanID:       "test404Create",
			buildFnError: fmt.Errorf("not found"),
			expectedChannelResult: VulnerabilityResult{
				ScanID:                "test404Create",
				ScanCreated:           false,
				AnalysisComplete:      false,
				ReportBuildInProgress: false,
				IsComplete:            true, // Should be marked complete (failed) on error
				Result:                nil,
				Error:                 fmt.Errorf("not found"),
			},
		},
		{
			name:         "successful scan creation",
			scanID:       "testSuccessCreate",
			buildFnError: nil,
			expectedChannelResult: VulnerabilityResult{
				ScanID:                "testSuccessCreate",
				ScanCreated:           true, // Should be marked as created on success
				AnalysisComplete:      false,
				ReportBuildInProgress: false,
				IsComplete:            false,
				Result:                nil,
				Error:                 nil,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a fresh result channel and store for each test
			testResultChannel := make(chan VulnerabilityResult, 10)
			store := &MemoryResultStore{Results: make(map[string]VulnerabilityResult)}

			// Temporarily replace the global channel for this test
			originalChannel := resultChannel
			resultChannel = testResultChannel
			defer func() { resultChannel = originalChannel }()

			// Start the result retriever to process channel results
			go store.resultRetriever()

			// Create build function that simulates image creation behavior
			buildFn := func() (bool, error) {
				if tt.buildFnError != nil {
					return false, tt.buildFnError
				}
				return true, nil // Image added successfully
			}

			// Call RequestCreateScan
			result := store.RequestCreateScan(tt.scanID, buildFn)

			// Since this is a new scan, the initial return should be empty
			assert.Equal(t, VulnerabilityResult{}, result)

			// Wait for channel result from async operation
			var channelResult VulnerabilityResult
			select {
			case channelResult = <-testResultChannel:
				assert.Equal(t, tt.expectedChannelResult.ScanID, channelResult.ScanID)
				assert.Equal(t, tt.expectedChannelResult.ScanCreated, channelResult.ScanCreated)
				assert.Equal(t, tt.expectedChannelResult.AnalysisComplete, channelResult.AnalysisComplete)
				assert.Equal(t, tt.expectedChannelResult.ReportBuildInProgress, channelResult.ReportBuildInProgress)
				assert.Equal(t, tt.expectedChannelResult.IsComplete, channelResult.IsComplete)
				assert.Equal(t, tt.expectedChannelResult.Result, channelResult.Result)

				if tt.expectedChannelResult.Error != nil {
					assert.Error(t, channelResult.Error)
					assert.Equal(t, tt.expectedChannelResult.Error.Error(), channelResult.Error.Error())
				} else {
					assert.NoError(t, channelResult.Error)
				}
			case <-time.After(1 * time.Second):
				t.Fatal("Expected result on channel but got timeout")
			}

			// Give enough time for the result retriever to process the channel result
			time.Sleep(50 * time.Millisecond)

			// Verify the final result was stored in the store and matches the channel result
			finalResult, exists := store.GetResult(tt.scanID)
			assert.True(t, exists)
			assert.Equal(t, channelResult.IsComplete, finalResult.IsComplete)
			assert.Equal(t, channelResult.ScanCreated, finalResult.ScanCreated)

			if channelResult.Error != nil {
				assert.Error(t, finalResult.Error)
				assert.Equal(t, channelResult.Error.Error(), finalResult.Error.Error())
			} else {
				assert.NoError(t, finalResult.Error)
			}
		})
	}
}

// Test that 404 errors propagate correctly through HasResult
func TestMemoryResultStore_HasResult_After404Error(t *testing.T) {
	store := &MemoryResultStore{Results: make(map[string]VulnerabilityResult)}

	// Add a result that failed due to 404
	failedResult := VulnerabilityResult{
		ScanID:     "test404HasResult",
		IsComplete: true, // Marked complete due to failure
		Error:      fmt.Errorf("not found"),
	}
	store.Results["test404HasResult"] = failedResult

	// HasResult should return true for failed scans (they are "complete")
	hasResult := store.HasResult("test404HasResult")
	assert.True(t, hasResult, "HasResult should return true for failed scans marked as complete")

	// PopResult should return the failed result
	result, exists := store.PopResult("test404HasResult")
	assert.True(t, exists)
	assert.True(t, result.IsComplete)
	assert.Error(t, result.Error)
	assert.Contains(t, result.Error.Error(), "not found")

	// After popping a complete result, it should be removed from store
	_, exists = store.GetResult("test404HasResult")
	assert.False(t, exists, "Failed result should be removed after PopResult")
}
