package merkle

import (
	"math/big"
	"testing"
)

// debugProof is a function used for debugging purposes. It logs the proofs to the testing logger.
//
// Parameters:
//   - t: a pointer to the testing.T object
//   - proofs: a slice of pointers to big.Int objects representing the proofs
//
// Returns:
//
//	none
func debugProof(t *testing.T, proofs []*big.Int) {
	t.Log("...proof")
	for k, v := range proofs {
		t.Logf("key[%d] 0x%s\n", k, v.Text(16))
	}
}

// TestGeneral_FixedSizeMerkleTree_Check1 is a Go function that tests the functionality of the FixedSizeMerkleTree.Check1 method.
//
// It creates a fixed-size Merkle tree with the given leaves and calculates the Merkle proof for a specific leaf. It then compares the manual proof generated with the expected proof and checks if the Merkle tree root matches the proof.
//
// Parameters:
//   - t: A testing.T object used for reporting test failures and logging.
//
// Returns:
//
//	none
func TestGeneral_FixedSizeMerkleTree_Check1(t *testing.T) {
	leaves := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4), big.NewInt(5), big.NewInt(6), big.NewInt(7)}
	merkleTree := NewFixedSizeMerkleTree(leaves)
	proof_7_0 := MerkleHash(big.NewInt(7), big.NewInt(0))
	proof_1_2 := MerkleHash(big.NewInt(1), big.NewInt(2))
	proof_3_4 := MerkleHash(big.NewInt(3), big.NewInt(4))
	proof_1_2_3_4 := MerkleHash(proof_1_2, proof_3_4)
	manualProof := []*big.Int{
		big.NewInt(6),
		proof_7_0,
		proof_1_2_3_4,
	}
	leaf := big.NewInt(5)
	proof, err := merkleTree.Proof(leaf)
	if err != nil {
		t.Fatal("should generate merkle proof, error", err)
	}
	if len(manualProof) != len(proof) {
		debugProof(t, proof)
		t.Fatalf("tree length should match, expected: %d, got: %d", len(manualProof), len(proof))
	}
	for i, p := range manualProof {
		if p.Cmp(proof[i]) != 0 {
			t.Fatalf("proof should match, expected: 0x%s, got: 0x%s", p.Text(16), proof[i].Text(16))
		}
	}
	if ok := ProofMerklePath(merkleTree.Root, leaf, proof); !ok {
		t.Logf("MerkleTree Root, 0x%s\n", merkleTree.Root.Text(16))
		t.Fatal("root should match proof. it does not")
	}
}

// TestRecursiveProofFixedSizeMerkleTree is a Go function that tests the correctness of the recursive proof generation in the FixedSizeMerkleTree.
//
// It creates a Merkle tree with multiple leaves, selects a specific leaf, and generates a Merkle proof using the recursiveProof method.
// The test then reconstructs the Merkle root using the generated proof and verifies that it matches the original root of the Merkle tree.
//
// Parameters:
//   - t: A testing.T object used for reporting test failures and logging.
//
// Returns:
//
//	none
func TestRecursiveProofFixedSizeMerkleTree(t *testing.T) {
	// Create a Merkle tree with multiple leaves
	leaves := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4), big.NewInt(5)}
	merkleTree := NewFixedSizeMerkleTree(leaves)

	// Choose a leaf for which to generate the Merkle proof
	targetLeaf := leaves[2] // Replace with the desired leaf

	// Generate the Merkle proof using the recursiveProof method
	proof, err := merkleTree.recursiveProof(targetLeaf, 0, []*big.Int{})
	if err != nil {
		t.Fatalf("Error generating Merkle proof: %v", err)
	}

	// Verify the correctness of the generated proof
	reconstructedRoot := reconstructRootFromProof(targetLeaf, proof)

	// Verify that the reconstructed root matches the original root
	if merkleTree.Root.Cmp(reconstructedRoot) != 0 {
		t.Fatalf(
			"Reconstructed Merkle root does not match the original root. Expected: 0x%s, Got: 0x%s",
			merkleTree.Root.Text(16),
			reconstructedRoot.Text(16),
		)
	}
}

// reconstructRootFromProof is a helper function that reconstructs the Merkle
// root from a given root, leaf, and Merkle proof.
func reconstructRootFromProof(leaf *big.Int, proof []*big.Int) *big.Int {
	currentHash := leaf
	for _, sibling := range proof {
		currentHash = MerkleHash(currentHash, sibling)
	}

	return currentHash
}

// TestFixedSizeMerkleTreeWithSortedLeaves tests the sorting functionality of the Merkle tree
func TestFixedSizeMerkleTreeWithSortedLeaves(t *testing.T) {
	// Test 1: Verify that sorting produces different roots for unsorted input
	unorderedLeaves := []*big.Int{big.NewInt(5), big.NewInt(2), big.NewInt(7), big.NewInt(1), big.NewInt(3)}

	// Create tree without sorting
	treeUnsorted := NewFixedSizeMerkleTree(unorderedLeaves)

	// Create tree with sorting
	treeSorted := NewFixedSizeMerkleTree(unorderedLeaves, WithSortedLeaves())

	// Roots should be different since input was not sorted
	if treeUnsorted.Root.Cmp(treeSorted.Root) == 0 {
		t.Fatal("Expected different roots for sorted vs unsorted trees with unordered input")
	}

	// Test 2: Verify that sorting produces the same root regardless of input order
	leaves1 := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4), big.NewInt(5)}
	leaves2 := []*big.Int{big.NewInt(5), big.NewInt(2), big.NewInt(4), big.NewInt(1), big.NewInt(3)}
	leaves3 := []*big.Int{big.NewInt(3), big.NewInt(1), big.NewInt(5), big.NewInt(2), big.NewInt(4)}

	tree1 := NewFixedSizeMerkleTree(leaves1, WithSortedLeaves())
	tree2 := NewFixedSizeMerkleTree(leaves2, WithSortedLeaves())
	tree3 := NewFixedSizeMerkleTree(leaves3, WithSortedLeaves())

	// All trees should have the same root
	if tree1.Root.Cmp(tree2.Root) != 0 {
		t.Fatalf("Expected same root for sorted trees, got tree1: 0x%s, tree2: 0x%s",
			tree1.Root.Text(16), tree2.Root.Text(16))
	}
	if tree1.Root.Cmp(tree3.Root) != 0 {
		t.Fatalf("Expected same root for sorted trees, got tree1: 0x%s, tree3: 0x%s",
			tree1.Root.Text(16), tree3.Root.Text(16))
	}

	// Test 3: Verify proof generation works with sorted leaves
	sortedLeaves := []*big.Int{big.NewInt(5), big.NewInt(2), big.NewInt(7), big.NewInt(1), big.NewInt(3)}
	treeSortedProof := NewFixedSizeMerkleTree(sortedLeaves, WithSortedLeaves())

	// The leaf value 3 should still be provable, even though it's sorted to a different position
	targetLeaf := big.NewInt(3)
	proof, err := treeSortedProof.Proof(targetLeaf)
	if err != nil {
		t.Fatalf("Error generating proof for sorted tree: %v", err)
	}

	// Verify the proof
	if !ProofMerklePath(treeSortedProof.Root, targetLeaf, proof) {
		t.Fatal("Proof verification failed for sorted tree")
	}
}

// TestFixedSizeMerkleTreeSortedVsManual tests that our sorting produces the same result as manually sorting
func TestFixedSizeMerkleTreeSortedVsManual(t *testing.T) {
	// Create unsorted leaves
	unsortedLeaves := []*big.Int{big.NewInt(10), big.NewInt(3), big.NewInt(7), big.NewInt(1), big.NewInt(15)}

	// Manually sort the leaves
	manualSorted := make([]*big.Int, len(unsortedLeaves))
	copy(manualSorted, unsortedLeaves)
	// Sort in ascending order (same as our implementation)
	for i := 0; i < len(manualSorted); i++ {
		for j := i + 1; j < len(manualSorted); j++ {
			if manualSorted[i].Cmp(manualSorted[j]) > 0 {
				manualSorted[i], manualSorted[j] = manualSorted[j], manualSorted[i]
			}
		}
	}

	// Create tree with manually sorted leaves (no sorting option)
	treeManual := NewFixedSizeMerkleTree(manualSorted)

	// Create tree with automatic sorting
	treeAutoSorted := NewFixedSizeMerkleTree(unsortedLeaves, WithSortedLeaves())

	// Both trees should have the same root
	if treeManual.Root.Cmp(treeAutoSorted.Root) != 0 {
		t.Fatalf("Manual sorting and automatic sorting produced different roots. Manual: 0x%s, Auto: 0x%s",
			treeManual.Root.Text(16), treeAutoSorted.Root.Text(16))
	}
}

// TestSortingOnlyAtLeafLevel verifies that sorting only happens at the leaf level, not at intermediate levels
func TestSortingOnlyAtLeafLevel(t *testing.T) {
	// Create leaves that would produce different intermediate nodes if sorted at each level
	leaves := []*big.Int{big.NewInt(4), big.NewInt(1), big.NewInt(3), big.NewInt(2)}

	// Build tree with sorting
	treeSorted := NewFixedSizeMerkleTree(leaves, WithSortedLeaves())

	// Manually build what the tree should look like with sorting ONLY at leaf level:
	// Sorted leaves: [1, 2, 3, 4]
	// Level 0 (leaves): [1, 2, 3, 4]
	// Level 1: [Hash(1,2), Hash(3,4)]
	// Root: Hash(Hash(1,2), Hash(3,4))

	sortedLeaves := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4)}
	hash12 := MerkleHash(sortedLeaves[0], sortedLeaves[1])
	hash34 := MerkleHash(sortedLeaves[2], sortedLeaves[3])
	expectedRoot := MerkleHash(hash12, hash34)

	if treeSorted.Root.Cmp(expectedRoot) != 0 {
		t.Fatalf("Tree root doesn't match expected value when sorting only at leaf level. Got: 0x%s, Expected: 0x%s",
			treeSorted.Root.Text(16), expectedRoot.Text(16))
	}

	// Verify the branches are structured correctly (not sorted at intermediate levels)
	if len(treeSorted.Branches) < 2 {
		t.Fatal("Expected at least 2 branch levels")
	}

	// First branch should be the sorted leaves
	firstBranch := treeSorted.Branches[0]
	for i, leaf := range sortedLeaves {
		if firstBranch[i].Cmp(leaf) != 0 {
			t.Fatalf("First branch leaf %d doesn't match expected sorted order", i)
		}
	}

	// Second branch should be the intermediate hashes (NOT sorted)
	secondBranch := treeSorted.Branches[1]
	if secondBranch[0].Cmp(hash12) != 0 || secondBranch[1].Cmp(hash34) != 0 {
		t.Fatal("Intermediate nodes were incorrectly sorted - they should maintain pairing order")
	}

	// If intermediate nodes were sorted, they might be in different order
	// Let's verify they're NOT sorted by checking if hash34 < hash12
	// If they were sorted and hash34 < hash12, the order would be reversed
	if hash34.Cmp(hash12) < 0 {
		// If intermediate sorting happened, secondBranch would be [hash34, hash12]
		// But we expect [hash12, hash34] regardless of their values
		if secondBranch[0].Cmp(hash34) == 0 {
			t.Fatal("Intermediate nodes appear to be sorted - this is incorrect!")
		}
	}
}
