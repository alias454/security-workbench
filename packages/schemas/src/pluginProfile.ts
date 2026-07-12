export interface PluginProfileDefinition {
  readonly name: string;
  readonly description: string;
  readonly plugins: readonly string[];
}
