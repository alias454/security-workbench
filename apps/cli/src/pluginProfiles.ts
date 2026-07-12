import type { PluginProfileDefinition } from "@security-workbench/schemas";

export const DEFAULT_PLUGIN_PROFILE_NAME = "default";

export const officialPluginProfiles = [
  {
    name: DEFAULT_PLUGIN_PROFILE_NAME,
    description: "Enable every valid official first-party workspace plugin.",
    plugins: [
      "core-output",
      "core-parsers",
      "core-reviewers",
      "core-scoring",
      "core-utilities",
      "plugin-mac-oui",
      "plugin-network-registries",
    ],
  },
  {
    name: "minimal",
    description: "Enable core local transforms, parsers, and output helpers only.",
    plugins: ["core-output", "core-parsers", "core-utilities"],
  },
] as const satisfies readonly PluginProfileDefinition[];
