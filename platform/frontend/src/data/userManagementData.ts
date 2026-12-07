import type { UserFormState } from '../types/userManagementTypes'

export const emptyUserForm: UserFormState = {
  name: '',
  email: '',
  role: 'Analyst',
  status: 'Active',
  department: '',
  phone: '',
  mfaEnabled: true,
}
