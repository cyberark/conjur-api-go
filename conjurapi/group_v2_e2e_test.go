package conjurapi

import (
	"testing"

	"github.com/cyberark/conjur-api-go/conjurapi/contract"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientV2_ReplaceGroup covers ReplaceGroup, which replaces a group's
// annotations, and the group list filter.
func TestClientV2_ReplaceGroup(t *testing.T) {
	utils, err := NewTestUtils(&Config{})
	require.NoError(t, err)
	SkipIfUnsupported(t, utils.Client(), contract.CapabilityGroupsV2)
	_, err = utils.Setup(emptyGroupPolicy)
	require.NoError(t, err)
	conjur := utils.Client().V2()

	group := Group{Branch: "data/test", Name: "test-users", Annotations: map[string]string{"a": "1", "b": "2"}}
	_, err = conjur.UpdateGroup(group)
	require.NoError(t, err)

	t.Run("replaces the annotations", func(t *testing.T) {
		replaced, err := conjur.ReplaceGroup(Group{Branch: group.Branch, Name: group.Name, Annotations: map[string]string{"c": "3"}})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"c": "3"}, replaced.Annotations, "PUT must drop the annotations it didn't send")
	})

	t.Run("clears them when given none", func(t *testing.T) {
		replaced, err := conjur.ReplaceGroup(Group{Branch: group.Branch, Name: group.Name})
		require.NoError(t, err)
		assert.Empty(t, replaced.Annotations)
	})

	t.Run("lists with a filter", func(t *testing.T) {
		list, err := conjur.ReadGroups(&GroupFilter{Limit: 100, Filter: "name contains test-users and branch eq data/test"})
		require.NoError(t, err)
		require.Len(t, list.Groups, 1)
		assert.Equal(t, "test-users", list.Groups[0].Name)
	})
}

// TestClientV2_GroupMemberKinds checks the member kinds SaaS uses - workload,
// which it lists members as - can be added and removed. The SDK used to
// accept only the legacy host.
func TestClientV2_GroupMemberKinds(t *testing.T) {
	utils, err := NewTestUtils(&Config{})
	require.NoError(t, err)
	SkipIfUnsupported(t, utils.Client(), contract.CapabilityGroupsV2)
	conjur := utils.Client().V2()
	if !conjur.config.IsSaaS() {
		t.Skip("Skipping off Secrets Manager SaaS: Self-Hosted names workload members host")
	}
	_, err = utils.Setup(emptyGroupPolicy)
	require.NoError(t, err)

	member := GroupMember{ID: "data/test/bob", Kind: "workload"}
	added, err := conjur.AddGroupMember("data/test/test-users", member)
	require.NoError(t, err)
	assert.Equal(t, "workload", added.Kind)

	members, err := conjur.ListGroupMembers("data/test/test-users", &GroupFilter{Filter: "kind eq workload"})
	require.NoError(t, err)
	require.Len(t, members.Members, 1)
	assert.Equal(t, member, members.Members[0])

	_, err = conjur.RemoveGroupMember("data/test/test-users", members.Members[0])
	require.NoError(t, err, "a member can be removed with the kind the list returned")
}
