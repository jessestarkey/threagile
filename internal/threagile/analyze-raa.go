package threagile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/threagile/threagile/pkg/input"
	"github.com/threagile/threagile/pkg/model"
	"github.com/threagile/threagile/pkg/risks"
)

// raaAsset is one technical asset's entry in raa.json: the two facts that every layer's
// Likelihood steps read.
type raaAsset struct {
	RAA             float64 `json:"raa"`
	InternetExposed bool    `json:"internet_exposed"`
	OutOfScope      bool    `json:"out_of_scope,omitempty"`
}

type raaOutput struct {
	TechnicalAssets map[string]raaAsset `json:"technical_assets"`
}

func (what *Threagile) initAnalyzeRAA() *Threagile {
	analyzeRAA := &cobra.Command{
		Use:   AnalyzeRAACommand,
		Short: "Score each technical asset's RAA and internet exposure, and write them to " + RAAFilename,
		RunE: func(cmd *cobra.Command, args []string) error {
			what.processArgs(cmd, args)
			progressReporter := DefaultProgressReporter{Verbose: what.config.GetVerbose()}

			modelInput := new(input.Model).Defaults()
			if err := modelInput.Load(what.config.GetInputFile()); err != nil {
				return fmt.Errorf("unable to load model yaml: %w", err)
			}
			parsed, err := model.AnalyzeRAA(modelInput, what.config, risks.GetBuiltInRiskRules(), progressReporter)
			if err != nil {
				return err
			}

			output := raaOutput{TechnicalAssets: make(map[string]raaAsset, len(parsed.TechnicalAssets))}
			for id, asset := range parsed.TechnicalAssets {
				output.TechnicalAssets[id] = raaAsset{
					RAA:             asset.RAA,
					InternetExposed: asset.IsInternetExposed(),
					OutOfScope:      asset.OutOfScope,
				}
			}

			data, err := json.MarshalIndent(output, "", "  ")
			if err != nil {
				return fmt.Errorf("unable to write %s: %w", RAAFilename, err)
			}
			if err := os.MkdirAll(what.config.GetOutputFolder(), 0750); err != nil {
				return fmt.Errorf("unable to create %s: %w", what.config.GetOutputFolder(), err)
			}
			// The custom engine reads the file as the user that runs the pipeline, who is not
			// always the user the container runs as.
			path := filepath.Join(what.config.GetOutputFolder(), RAAFilename)
			if err := os.WriteFile(path, data, 0644); err != nil { // #nosec G306
				return fmt.Errorf("unable to write %s: %w", path, err)
			}
			progressReporter.Infof("Wrote %s", path)
			return nil
		},
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
	}

	what.rootCmd.AddCommand(analyzeRAA)

	return what
}
