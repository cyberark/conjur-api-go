package conjurapi

import (
	"testing"

	"github.com/cyberark/conjur-api-go/conjurapi/contract"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientV2_ReplaceStaticSecret replaces a plain variable through the V2
// static secret API, as `conjur variable set` does: it sends the current
// annotations back with the new value so they survive the replace.
func TestClientV2_ReplaceStaticSecret(t *testing.T) {
	utils, err := NewTestUtils(&Config{})
	require.NoError(t, err)
	SkipIfUnsupported(t, utils.Client(), contract.CapabilityStaticSecretV2)

	_, err = utils.Setup(`
- !variable
  id: replace-me
  annotations:
    team: qa
`)
	require.NoError(t, err)

	conjur := utils.Client().V2()
	id := utils.IDWithPath("replace-me")

	t.Run("a replace with the current annotations keeps them", func(t *testing.T) {
		current, err := conjur.GetStaticSecretDetails(id)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"team": "qa"}, current.Annotations)

		replaced, err := conjur.ReplaceStaticSecret(id, StaticSecretReplacement{
			Value:       "from-v2",
			MimeType:    current.MimeType,
			Annotations: current.Annotations,
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"team": "qa"}, replaced.Annotations)

		value, err := utils.Client().RetrieveSecret(id)
		require.NoError(t, err)
		assert.Equal(t, "from-v2", string(value))
	})

	t.Run("a replace without annotations removes them", func(t *testing.T) {
		replaced, err := conjur.ReplaceStaticSecret(id, StaticSecretReplacement{Value: "again"})
		require.NoError(t, err)
		assert.Empty(t, replaced.Annotations)
	})
}
