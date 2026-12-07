export type Role = 'Analyst' | 'Administrator'

export type AppView = 'login' | 'mfa' | 'app'

export type AuthenticatedUser = {
  email: string
  role: Role
  name: string
}
