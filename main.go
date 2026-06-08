package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// State represents the endpoint state.
type State string

const (
	StateRestoring    State = "Restoring"
	StateRegenerating State = "Regenerating"
	StateReady        State = "Ready"
	StateFailSecure   State = "FailSecure"
)

// PolicyMap represents the eBPF policy map.
type PolicyMap struct {
	mu      sync.Mutex
	rules   map[string]bool
	version uint64
}

func NewPolicyMap() *PolicyMap {
	return &PolicyMap{
		rules: make(map[string]bool),
	}
}

func (pm *PolicyMap) Update(rules map[string]bool, version uint64) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	// Simulate map write latency/error
	time.Sleep(10 * time.Millisecond)
	pm.rules = make(map[string]bool)
	for k, v := range rules {
		pm.rules[k] = v
	}
	pm.version = version
	return nil
}

// PolicyRepository tracks the global policy revisions.
type PolicyRepository struct {
	mu       sync.RWMutex
	revision uint64
	rules    map[string]bool
}

func NewPolicyRepository() *PolicyRepository {
	return &PolicyRepository{
		rules: make(map[string]bool),
	}
}

func (pr *PolicyRepository) UpdateRules(rules map[string]bool) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	pr.rules = make(map[string]bool)
	for k, v := range rules {
		pr.rules[k] = v
	}
	pr.revision++
}

func (pr *PolicyRepository) GetPolicy(revision uint64) (map[string]bool, uint64) {
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	rules := make(map[string]bool)
	for k, v := range pr.rules {
		rules[k] = v
	}
	return rules, pr.revision
}

func (pr *PolicyRepository) CurrentRevision() uint64 {
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	return pr.revision
}

// Metrics tracks policy map synchronization latency and failures.
type Metrics struct {
	SyncSuccessCount uint64
	SyncFailureCount uint64
	SyncLatencyMs    uint64
}

var globalMetrics Metrics

// Endpoint represents a Cilium endpoint.
type Endpoint struct {
	mu               sync.RWMutex
	id               string
	state            State
	securityIdentity string
	policyMap        *PolicyMap
	policyRevision   uint64
}

func NewEndpoint(id string, identity string) *Endpoint {
	return &Endpoint{
		id:               id,
		state:            StateFailSecure, // Default to fail-secure
		securityIdentity: identity,
		policyMap:        NewPolicyMap(),
	}
}

func (e *Endpoint) GetState() State {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.state
}

func (e *Endpoint) GetSecurityIdentity() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.securityIdentity
}

func (e *Endpoint) SetSecurityIdentity(identity string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.securityIdentity = identity
}

// Regenerate performs the endpoint regeneration.
func (e *Endpoint) Regenerate(ctx context.Context, repo *PolicyRepository) error {
	start := time.Now()

	// 1. Lock the endpoint and transition to a fail-secure state during regeneration
	e.mu.Lock()
	e.state = StateFailSecure
	initialIdentity := e.securityIdentity
	e.mu.Unlock()

	// 2. Policy calculation
	// Retrieve the current policy revision and rules
	rules, repoRevision := repo.GetPolicy(repo.CurrentRevision())

	// Simulate policy calculation latency
	time.Sleep(5 * time.Millisecond)

	// 3. Check if security identity changed mid-regeneration
	e.mu.RLock()
	currentIdentity := e.securityIdentity
	e.mu.RUnlock()

	if initialIdentity != currentIdentity {
		atomic.AddUint64(&globalMetrics.SyncFailureCount, 1)
		return errors.New("security identity changed during policy calculation, aborting regeneration")
	}

	// 4. eBPF Policy Map Update
	err := e.policyMap.Update(rules, repoRevision)
	if err != nil {
		atomic.AddUint64(&globalMetrics.SyncFailureCount, 1)
		return fmt.Errorf("failed to update policy map: %w", err)
	}

	// 5. BPF Program Loading (simulated)
	time.Sleep(5 * time.Millisecond)

	// 6. Final check and transition to Ready
	e.mu.Lock()
	defer e.mu.Unlock()

	// Re-verify identity before marking ready
	if e.securityIdentity != initialIdentity {
		e.state = StateFailSecure
		atomic.AddUint64(&globalMetrics.SyncFailureCount, 1)
		return errors.New("security identity changed before committing state, aborting regeneration")
	}

	e.state = StateReady
	e.policyRevision = repoRevision

	elapsed := time.Since(start).Milliseconds()
	atomic.AddUint64(&globalMetrics.SyncLatencyMs, uint64(elapsed))
	atomic.AddUint64(&globalMetrics.SyncSuccessCount, 1)

	return nil
}

func main() {
	fmt.Println("Starting Cilium Endpoint Regeneration Simulation...")

	repo := NewPolicyRepository()
	repo.UpdateRules(map[string]bool{"allow-http": true})

	ep := NewEndpoint("ep-1", "identity-v1")

	// Run a simulation of concurrent policy updates, identity changes, and regeneration
	var wg sync.WaitGroup

	// 1. Continuous regeneration loop
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			err := ep.Regenerate(context.Background(), repo)
			if err != nil {
				fmt.Printf("[Regen] Error: %v\n", err)
			} else {
				fmt.Printf("[Regen] Success. State: %s, Revision: %d\n", ep.GetState(), ep.policyRevision)
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	// 2. Concurrent policy updates
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			time.Sleep(25 * time.Millisecond)
			repo.UpdateRules(map[string]bool{fmt.Sprintf("allow-rule-%d", i): true})
			fmt.Printf("[Policy] Updated policy repository to revision %d\n", repo.CurrentRevision())
		}
	}()

	// 3. Concurrent identity changes (simulating pod churn)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 3; i++ {
			time.Sleep(40 * time.Millisecond)
			newIdentity := fmt.Sprintf("identity-v%d", i+2)
			ep.SetSecurityIdentity(newIdentity)
			fmt.Printf("[Identity] Changed endpoint identity to %s\n", newIdentity)
		}
	}()

	wg.Wait()

	fmt.Println("Simulation finished.")
	fmt.Printf("Metrics - Successes: %d, Failures: %d, Total Latency: %dms\n",
		atomic.LoadUint64(&globalMetrics.SyncSuccessCount),
		atomic.LoadUint64(&globalMetrics.SyncFailureCount),
		atomic.LoadUint64(&globalMetrics.SyncLatencyMs),
	)
}