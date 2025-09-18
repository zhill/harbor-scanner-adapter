package anchore

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/anchore/harbor-scanner-adapter/pkg/model/anchore"
)

// Db update cache tests
func TestUpdateTimestmapCache(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer UpdateTimestampCache.Flush()
	testT := time.Now()
	UpdateTimestampCache.Add("db", testT)

	if UpdateTimestampCache.Cache.Len() == 0 {
		t.Fatal("not cached")
	}

	if _, ok := UpdateTimestampCache.Get("db"); !ok {
		t.Fatal("not cached")
	}
}

func TestGetCachedDbUpdateTime(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer UpdateTimestampCache.Flush()

	_, ok := UpdateTimestampCache.Get("db")
	if ok {
		t.Fatal("Found cached db time, but no value should be found")
	}

	testT := time.Now()
	UpdateTimestampCache.Add("db", testT)

	if t2, ok := UpdateTimestampCache.Get("db"); !ok {
		t.Fatal("not cached")
	} else if t2 != testT {
		t.Fatal("wrong ts cached")
	}
}

func TestFlushDBUpdateCache(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer UpdateTimestampCache.Flush()
	testT := time.Now()
	UpdateTimestampCache.Add("db", testT)
	foundT, ok := UpdateTimestampCache.Get("db")
	if !ok || foundT != testT {
		t.Fail()
	}
	UpdateTimestampCache.Flush()
	_, ok = UpdateTimestampCache.Get("db")
	if ok {
		t.Fail()
	}
}

// Vuln description cache tests
func TestGetCachedVulnDescription(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer DescriptionCache.Flush()
	desc1 := anchore.NamespacedVulnerability{
		ID:          "cve123",
		Namespace:   "debian:8",
		Description: "some description worth noting",
	}

	desc2 := anchore.NamespacedVulnerability{
		ID:          "cve123",
		Namespace:   "debian:8",
		Description: "",
	}

	DescriptionCache.Add(desc1.ID, desc1.Description)
	if DescriptionCache.Cache.Len() != 1 {
		t.Fatal("cache length is not one", DescriptionCache.Cache.Len())
	}

	r, ok := DescriptionCache.Get(desc2.ID)
	if !ok {
		t.Fatal("not found, should have been found")
	}

	if r != desc1.Description {
		t.Fatal("wrong result:", r)
	}
}

func TestCacheVulnDescription(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer DescriptionCache.Flush()
	desc1 := anchore.NamespacedVulnerability{
		ID:          "cve123",
		Namespace:   "debian:8",
		Description: "some description worth noting",
	}

	DescriptionCache.Add(desc1.ID, desc1.Description)

	DescriptionCache.Flush()

	_, ok := DescriptionCache.Get(desc1.ID)
	if ok {
		t.Fatal("should not get value after flush")
	}
}

func TestCacheVulnDescriptionTimeout(t *testing.T) {
	t.SkipNow()
	err := InitCaches(DefaultCacheConfig)
	testTTL := 3 * time.Second
	DescriptionCache.TTL = testTTL
	if err != nil {
		t.Fatal(err)
	}
	defer DescriptionCache.Flush()
	desc1 := anchore.NamespacedVulnerability{
		ID:          "cve123",
		Namespace:   "debian:8",
		Description: "some description worth noting",
	}

	DescriptionCache.Add("cve123", desc1)
	sleepDuration := (testTTL + 1)
	t.Log("Sleeping to test ttl: ", testTTL+1)
	time.Sleep(sleepDuration)

	_, ok := DescriptionCache.Get("cve123")
	if ok {
		t.Fatal("should not get value after timeout")
	}
	if DescriptionCache.Cache.Len() > 0 {
		t.Fatal("should not have any cached entries after ttl + request")
	}
}

// Test for manual checks of memory usage for various sizes of data
func TestVulnDescriptionCacheSize(t *testing.T) {
	t.SkipNow()
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}
	tmp := make([]byte, 1000)

	for i := 0; i < 10000; i++ {
		_, err := rand.Read(tmp)
		if err != nil {
			t.Fatal(err)
		}

		desc := base64.StdEncoding.EncodeToString(tmp)

		DescriptionCache.Add(fmt.Sprintf("id%d", i), anchore.NamespacedVulnerability{
			ID:          fmt.Sprintf("cve-%d", i),
			Namespace:   "debian:9",
			Description: desc,
		})
	}
}

// Vuln report cache tests
func TestGetCachedVulnReport(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer ReportCache.Flush()

	ReportCache.Add("digest123", anchore.ImageVulnerabilityReport{
		ImageDigest:     "digest123",
		Vulnerabilities: nil,
	})

	t.Log("TTL: ", ReportCache.TTL)
	if ReportCache.Cache.Len() != 1 {
		t.Fatal("cache length is not one", ReportCache.Cache.Len())
	}

	r, ok := ReportCache.Get("digest123")
	if !ok {
		t.Fatal("not found, should have been found")
	}

	if r.(anchore.ImageVulnerabilityReport).ImageDigest != "digest123" {
		t.Fatal("wrong result:", r)
	}
}

func TestCacheVulnReport(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer ReportCache.Flush()

	ReportCache.Add("digest123", anchore.ImageVulnerabilityReport{
		ImageDigest:     "digest123",
		Vulnerabilities: nil,
	})

	ReportCache.Flush()

	_, ok := ReportCache.Get("digest123")
	if ok {
		t.Fatal("should not get value after flush")
	}
}

// Test disabled cache behavior
func TestDisabledCache(t *testing.T) {
	disabledConfig := CacheConfiguration{
		VulnDescriptionCacheEnabled:  false,
		VulnDescriptionCacheMaxCount: 10,
		VulnDescriptionCacheTTL:      300,
		DBUpdateCacheEnabled:         false,
		DBUpdatedCacheTTL:            300,
		VulnReportCacheEnabled:       false,
		VulnReportCacheMaxCount:      10,
		VulnReportCacheTTL:           300,
	}

	err := InitCaches(disabledConfig)
	if err != nil {
		t.Fatal(err)
	}

	// Test that disabled caches don't store anything
	DescriptionCache.Add("test", "description")
	if _, ok := DescriptionCache.Get("test"); ok {
		t.Error("disabled description cache should not store values")
	}

	ReportCache.Add("digest", anchore.ImageVulnerabilityReport{ImageDigest: "digest"})
	if _, ok := ReportCache.Get("digest"); ok {
		t.Error("disabled report cache should not store values")
	}

	UpdateTimestampCache.Add("db", time.Now())
	if _, ok := UpdateTimestampCache.Get("db"); ok {
		t.Error("disabled timestamp cache should not store values")
	}
}

// Test cache with zero TTL
func TestZeroTTLCache(t *testing.T) {
	zeroTTLConfig := CacheConfiguration{
		VulnDescriptionCacheEnabled:  true,
		VulnDescriptionCacheMaxCount: 10,
		VulnDescriptionCacheTTL:      0, // Zero TTL should expire immediately
		DBUpdateCacheEnabled:         true,
		DBUpdatedCacheTTL:            0,
		VulnReportCacheEnabled:       true,
		VulnReportCacheMaxCount:      10,
		VulnReportCacheTTL:           0,
	}

	err := InitCaches(zeroTTLConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		DescriptionCache.Flush()
		ReportCache.Flush()
		UpdateTimestampCache.Flush()
	}()

	// Add items to cache
	DescriptionCache.Add("cve123", "description")
	ReportCache.Add("digest123", anchore.ImageVulnerabilityReport{ImageDigest: "digest123"})
	UpdateTimestampCache.Add("db", time.Now())

	// Small delay to ensure timestamps differ
	time.Sleep(1 * time.Millisecond)

	// Items should be expired immediately due to zero TTL
	if _, ok := DescriptionCache.Get("cve123"); ok {
		t.Error("zero TTL cache should expire items immediately")
	}
	if _, ok := ReportCache.Get("digest123"); ok {
		t.Error("zero TTL cache should expire items immediately")
	}
	if _, ok := UpdateTimestampCache.Get("db"); ok {
		t.Error("zero TTL cache should expire items immediately")
	}
}

// Test cache size limits
func TestCacheSizeLimit(t *testing.T) {
	smallConfig := CacheConfiguration{
		VulnDescriptionCacheEnabled:  true,
		VulnDescriptionCacheMaxCount: 2, // Very small cache
		VulnDescriptionCacheTTL:      300,
		DBUpdateCacheEnabled:         true,
		DBUpdatedCacheTTL:            300,
		VulnReportCacheEnabled:       true,
		VulnReportCacheMaxCount:      2, // Very small cache
		VulnReportCacheTTL:           300,
	}

	err := InitCaches(smallConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		DescriptionCache.Flush()
		ReportCache.Flush()
	}()

	// Fill description cache beyond limit
	DescriptionCache.Add("cve1", "description1")
	DescriptionCache.Add("cve2", "description2")
	DescriptionCache.Add("cve3", "description3") // Should evict oldest

	// First item should be evicted
	if _, ok := DescriptionCache.Get("cve1"); ok {
		t.Error("cache should evict oldest items when size limit exceeded")
	}
	// Newer items should still be present
	if _, ok := DescriptionCache.Get("cve2"); !ok {
		t.Error("recent cache item should still be present")
	}
	if _, ok := DescriptionCache.Get("cve3"); !ok {
		t.Error("most recent cache item should be present")
	}

	// Test report cache size limit
	ReportCache.Add("digest1", anchore.ImageVulnerabilityReport{ImageDigest: "digest1"})
	ReportCache.Add("digest2", anchore.ImageVulnerabilityReport{ImageDigest: "digest2"})
	ReportCache.Add("digest3", anchore.ImageVulnerabilityReport{ImageDigest: "digest3"})

	if _, ok := ReportCache.Get("digest1"); ok {
		t.Error("cache should evict oldest items when size limit exceeded")
	}
	if _, ok := ReportCache.Get("digest2"); !ok {
		t.Error("recent cache item should still be present")
	}
	if _, ok := ReportCache.Get("digest3"); !ok {
		t.Error("most recent cache item should be present")
	}
}

// Test empty and nil key handling
func TestEmptyAndNilKeys(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		DescriptionCache.Flush()
		ReportCache.Flush()
		UpdateTimestampCache.Flush()
	}()

	// Test empty string keys
	DescriptionCache.Add("", "empty key description")
	if desc, ok := DescriptionCache.Get(""); !ok {
		t.Error("cache should handle empty string keys")
	} else if desc != "empty key description" {
		t.Error("cache should return correct value for empty string key")
	}

	// Test with empty values
	DescriptionCache.Add("empty_value", "")
	if desc, ok := DescriptionCache.Get("empty_value"); !ok {
		t.Error("cache should handle empty values")
	} else if desc != "" {
		t.Error("cache should return empty string value correctly")
	}

	// Test with nil interface values
	ReportCache.Add("nil_report", nil)
	if report, ok := ReportCache.Get("nil_report"); !ok {
		t.Error("cache should handle nil values")
	} else if report != nil {
		t.Error("cache should return nil value correctly")
	}
}

// Test concurrent cache access
func TestConcurrentCacheAccess(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer DescriptionCache.Flush()

	const numGoroutines = 50
	const numOperations = 100

	// Test concurrent reads and writes
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				key := fmt.Sprintf("cve%d_%d", id, j)
				value := fmt.Sprintf("description%d_%d", id, j)

				// Add to cache
				DescriptionCache.Add(key, value)

				// Immediately try to get it
				if desc, ok := DescriptionCache.Get(key); ok {
					if desc != value {
						t.Errorf("concurrent access returned wrong value: expected %s, got %s", value, desc)
					}
				}
			}
		}(i)
	}

	wg.Wait()
}

// Test cache flush during concurrent operations
func TestConcurrentFlush(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}

	const numGoroutines = 10
	var wg sync.WaitGroup
	wg.Add(numGoroutines + 1) // +1 for the flush goroutine

	// Goroutines adding items
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				DescriptionCache.Add(fmt.Sprintf("cve%d_%d", id, j), fmt.Sprintf("desc%d_%d", id, j))
				time.Sleep(1 * time.Millisecond)
			}
		}(i)
	}

	// Goroutine periodically flushing
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			// Sleep enough (>100 ms total) to ensure flush is the last thing to run
			time.Sleep(15 * time.Millisecond)
			DescriptionCache.Flush()
		}
	}()

	wg.Wait()

	// After all operations, cache should be empty due to final flush
	if DescriptionCache.Cache.Len() != 0 {
		t.Error("cache should be empty after concurrent flush operations")
	}
}

// Test TTL expiration during get operations
func TestTTLExpirationDuringGet(t *testing.T) {
	shortTTLConfig := CacheConfiguration{
		VulnDescriptionCacheEnabled:  true,
		VulnDescriptionCacheMaxCount: 10,
		VulnDescriptionCacheTTL:      1, // 1 second TTL
		DBUpdateCacheEnabled:         true,
		DBUpdatedCacheTTL:            1,
		VulnReportCacheEnabled:       true,
		VulnReportCacheMaxCount:      10,
		VulnReportCacheTTL:           1,
	}

	err := InitCaches(shortTTLConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		DescriptionCache.Flush()
		ReportCache.Flush()
		UpdateTimestampCache.Flush()
	}()

	// Add items
	DescriptionCache.Add("cve123", "description")
	ReportCache.Add("digest123", anchore.ImageVulnerabilityReport{ImageDigest: "digest123"})
	UpdateTimestampCache.Add("db", time.Now())

	// Verify items are initially present
	if _, ok := DescriptionCache.Get("cve123"); !ok {
		t.Error("item should be present initially")
	}
	if _, ok := ReportCache.Get("digest123"); !ok {
		t.Error("item should be present initially")
	}
	if _, ok := UpdateTimestampCache.Get("db"); !ok {
		t.Error("item should be present initially")
	}

	// Wait for TTL to expire
	time.Sleep(1200 * time.Millisecond) // Wait slightly longer than TTL

	// Items should be expired and removed during get
	if _, ok := DescriptionCache.Get("cve123"); ok {
		t.Error("expired item should be removed from cache")
	}
	if _, ok := ReportCache.Get("digest123"); ok {
		t.Error("expired item should be removed from cache")
	}
	if _, ok := UpdateTimestampCache.Get("db"); ok {
		t.Error("expired item should be removed from cache")
	}

	// Cache should be empty after expired items are removed
	if DescriptionCache.Cache.Len() != 0 {
		t.Error("cache should be empty after expired items are removed")
	}
	if ReportCache.Cache.Len() != 0 {
		t.Error("cache should be empty after expired items are removed")
	}
	if UpdateTimestampCache.Cache.Len() != 0 {
		t.Error("cache should be empty after expired items are removed")
	}
}

// Test cache behavior with negative TTL
func TestNegativeTTLCache(t *testing.T) {
	negativeTTLConfig := CacheConfiguration{
		VulnDescriptionCacheEnabled:  true,
		VulnDescriptionCacheMaxCount: 10,
		VulnDescriptionCacheTTL:      -1, // Negative TTL
		DBUpdateCacheEnabled:         true,
		DBUpdatedCacheTTL:            -1,
		VulnReportCacheEnabled:       true,
		VulnReportCacheMaxCount:      10,
		VulnReportCacheTTL:           -1,
	}

	err := InitCaches(negativeTTLConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		DescriptionCache.Flush()
		ReportCache.Flush()
		UpdateTimestampCache.Flush()
	}()

	// Add items to cache
	DescriptionCache.Add("cve123", "description")
	ReportCache.Add("digest123", anchore.ImageVulnerabilityReport{ImageDigest: "digest123"})
	UpdateTimestampCache.Add("db", time.Now())

	// Items should be expired immediately due to negative TTL
	if _, ok := DescriptionCache.Get("cve123"); ok {
		t.Error("negative TTL cache should expire items immediately")
	}
	if _, ok := ReportCache.Get("digest123"); ok {
		t.Error("negative TTL cache should expire items immediately")
	}
	if _, ok := UpdateTimestampCache.Get("db"); ok {
		t.Error("negative TTL cache should expire items immediately")
	}
}

// Test cache with very large TTL values
func TestLargeTTLCache(t *testing.T) {
	largeTTLConfig := CacheConfiguration{
		VulnDescriptionCacheEnabled:  true,
		VulnDescriptionCacheMaxCount: 10,
		VulnDescriptionCacheTTL:      999999, // Very large TTL
		DBUpdateCacheEnabled:         true,
		DBUpdatedCacheTTL:            999999,
		VulnReportCacheEnabled:       true,
		VulnReportCacheMaxCount:      10,
		VulnReportCacheTTL:           999999,
	}

	err := InitCaches(largeTTLConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		DescriptionCache.Flush()
		ReportCache.Flush()
		UpdateTimestampCache.Flush()
	}()

	// Add items to cache
	DescriptionCache.Add("cve123", "description")
	ReportCache.Add("digest123", anchore.ImageVulnerabilityReport{ImageDigest: "digest123"})
	UpdateTimestampCache.Add("db", time.Now())

	// Wait a bit
	time.Sleep(100 * time.Millisecond)

	// Items should still be present due to large TTL
	if _, ok := DescriptionCache.Get("cve123"); !ok {
		t.Error("large TTL cache should keep items for long time")
	}
	if _, ok := ReportCache.Get("digest123"); !ok {
		t.Error("large TTL cache should keep items for long time")
	}
	if _, ok := UpdateTimestampCache.Get("db"); !ok {
		t.Error("large TTL cache should keep items for long time")
	}
}

// Test adding same key multiple times
func TestCacheKeyOverwrite(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer DescriptionCache.Flush()

	// Add initial value
	DescriptionCache.Add("cve123", "original description")

	if desc, ok := DescriptionCache.Get("cve123"); !ok {
		t.Error("initial value should be present")
	} else if desc != "original description" {
		t.Error("initial value should match")
	}

	// Overwrite with new value
	DescriptionCache.Add("cve123", "updated description")

	if desc, ok := DescriptionCache.Get("cve123"); !ok {
		t.Error("updated value should be present")
	} else if desc != "updated description" {
		t.Error("value should be updated")
	}

	// Cache should still have only one item
	if DescriptionCache.Cache.Len() != 1 {
		t.Error("cache should contain only one item after overwrite")
	}
}

// Test cache with zero size limit (should be unlimited)
func TestZeroSizeCache(t *testing.T) {
	zeroSizeConfig := CacheConfiguration{
		VulnDescriptionCacheEnabled:  true,
		VulnDescriptionCacheMaxCount: 0, // Zero size should mean unlimited
		VulnDescriptionCacheTTL:      300,
		DBUpdateCacheEnabled:         true,
		DBUpdatedCacheTTL:            300,
		VulnReportCacheEnabled:       true,
		VulnReportCacheMaxCount:      0, // Zero size should mean unlimited
		VulnReportCacheTTL:           300,
	}

	err := InitCaches(zeroSizeConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		DescriptionCache.Flush()
		ReportCache.Flush()
	}()

	// Add many items to zero-size cache (should accept unlimited items)
	numItems := 100
	for i := 0; i < numItems; i++ {
		key := fmt.Sprintf("cve%d", i)
		value := fmt.Sprintf("description%d", i)
		DescriptionCache.Add(key, value)

		reportKey := fmt.Sprintf("digest%d", i)
		ReportCache.Add(reportKey, anchore.ImageVulnerabilityReport{ImageDigest: reportKey})
	}

	// All items should be stored since zero size means unlimited
	for i := 0; i < numItems; i++ {
		key := fmt.Sprintf("cve%d", i)
		if _, ok := DescriptionCache.Get(key); !ok {
			t.Errorf("zero-size (unlimited) cache should store item %s", key)
		}

		reportKey := fmt.Sprintf("digest%d", i)
		if _, ok := ReportCache.Get(reportKey); !ok {
			t.Errorf("zero-size (unlimited) cache should store item %s", reportKey)
		}
	}

	// Cache should contain all items
	if DescriptionCache.Cache.Len() != numItems {
		t.Errorf("zero-size cache should have length %d, got %d", numItems, DescriptionCache.Cache.Len())
	}
	if ReportCache.Cache.Len() != numItems {
		t.Errorf("zero-size cache should have length %d, got %d", numItems, ReportCache.Cache.Len())
	}
}

// Test simple flush behavior to verify cache.Clear() works
func TestSimpleFlush(t *testing.T) {
	err := InitCaches(DefaultCacheConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer DescriptionCache.Flush()

	// Add some items
	DescriptionCache.Add("test1", "value1")
	DescriptionCache.Add("test2", "value2")
	DescriptionCache.Add("test3", "value3")

	// Verify items are present
	if DescriptionCache.Cache.Len() != 3 {
		t.Errorf("Expected cache length 3, got %d", DescriptionCache.Cache.Len())
	}

	// Flush the cache
	DescriptionCache.Flush()

	// Verify cache is empty after flush
	if DescriptionCache.Cache.Len() != 0 {
		t.Errorf("Expected cache length 0 after flush, got %d", DescriptionCache.Cache.Len())
	}

	// Verify items are no longer retrievable
	if _, ok := DescriptionCache.Get("test1"); ok {
		t.Error("Item should not be retrievable after flush")
	}
	if _, ok := DescriptionCache.Get("test2"); ok {
		t.Error("Item should not be retrievable after flush")
	}
	if _, ok := DescriptionCache.Get("test3"); ok {
		t.Error("Item should not be retrievable after flush")
	}
}
