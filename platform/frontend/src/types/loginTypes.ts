export type LoginPageProps = {
  // Resolves to an error message, or null when the second factor comes next
  onSignIn: (email: string, password: string) => Promise<string | null>
}
