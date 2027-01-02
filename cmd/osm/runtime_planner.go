package main

import (
	"context"
	"fmt"
	"strings"

	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/loop"
)

// coveragePlanner is a deterministic RuntimePlanner backed by the live coverage
// matrix and attack-surface graph. It turns the highest-priority open cells into
// evidence-based attack-path guidance for the executor, without inventing edges
// or bypassing scope/evidence gates.
type coveragePlanner struct {
	state *blackboard.State
	cov   *coverage.Matrix
	graph *attackgraph.Graph
}

func (p *coveragePlanner) PlannerSnapshot(_ context.Context, _ loop.AttackPathConfig) (loop.PlannerResult, error) {
	if p == nil || p.cov == nil || p.state == nil {
		return loop.PlannerResult{}, nil
	}
	candidates := p.cov.RankedCandidates("", 3)
	if len(candidates) == 0 {
		return loop.PlannerResult{}, nil
	}
	snap := loop.AttackPathSnapshot{
		Enabled:    true,
		Discovered: len(candidates),
	}
	if p.graph != nil {
		s := p.graph.Snapshot()
		snap.GraphNodes = len(s.Assets) + len(s.Exploration)
		snap.GraphEdges = len(s.AssetEdges) + len(s.ExplorationEdges)
	}
	for _, c := range candidates {
		nodes := []string{c.Asset, c.Endpoint}
		if c.Parameter != "" {
			nodes = append(nodes, c.Parameter)
		}
		summary := fmt.Sprintf("%s on %s%s", c.VulnClass, c.Asset, c.Endpoint)
		if c.Reason != "" {
			summary += " — " + c.Reason
		}
		snap.Results = append(snap.Results, loop.AttackPathResult{
			Summary: summary,
			Score:   min(c.Priority, 1.0),
			Valid:   true,
			Reviewer: loop.AttackPathReviewer{
				Recommendation: "Check this coverage cell with scoped tools and record the result with coverage_assess.",
			},
			LLMContext: loop.AttackPathLLMContext{
				PathNodes:         nodes,
				OpenPrerequisites: []string{"back the assessment with logged Blackboard execution IDs"},
			},
			Candidate: loop.AttackPathCandidate{Path: nodes},
		})
	}
	top := candidates[0]
	return loop.PlannerResult{
		Snapshot: snap,
		EvaluateAlignment: func(tool, args, input string) loop.AttackPathAlignment {
			low := strings.ToLower(tool + " " + args + " " + input)
			aligned := top.Endpoint != "" && strings.Contains(low, strings.ToLower(top.Endpoint))
			if !aligned && top.VulnClass != "" && strings.Contains(low, strings.ToLower(top.VulnClass)) {
				aligned = true
			}
			out := loop.AttackPathAlignment{
				Relation: "coverage-cell", Aligned: aligned, MatchedNodes: []string{top.ID},
			}
			if aligned {
				out.MatchedPaths = []string{top.VulnClass}
			} else {
				out.Reason = "call did not address the top-ranked coverage cell " + top.ID
			}
			return out
		},
	}, nil
}
