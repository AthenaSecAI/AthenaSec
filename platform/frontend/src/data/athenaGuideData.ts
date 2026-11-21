/*
  What Athena says at the top of each page in Visual mode: what the page
  is for, in one or two plain sentences. Keyed by route.
*/
export type AthenaTip = {
  title: string
  text: string
}

export const ATHENA_TIPS: Record<string, AthenaTip> = {
  '/app/alerts': {
    title: 'These are the threats I spotted today.',
    text: 'The most serious are at the top. Pick one and I will explain what happened and what I suggest.',
  },
  '/app/cases': {
    title: 'Investigations are threats someone is looking into.',
    text: 'Each one collects what we know so far and who is working on it.',
  },
  '/app/incident': {
    title: 'This is everything I have done to protect you.',
    text: 'Each action shows what I did, why, and who allowed it.',
  },
  '/app/approvals': {
    title: 'Some actions need a person to say yes first.',
    text: 'Look at what I want to do and approve it or turn it down. Nothing runs until you decide.',
  },
  '/app/configuration': {
    title: 'These settings decide what counts as a threat.',
    text: 'Change them carefully: every change is written to the history.',
  },
  '/app/response-policies': {
    title: 'These are the rules I follow before I act.',
    text: 'You choose what I may do on my own, what needs a person to approve, and what I must never do.',
  },
  '/app/user-management': {
    title: 'These are the people who can use AthenaSec.',
    text: 'Add people, change what they can see, or switch on two-step sign-in for them.',
  },
  '/app/audit-logs': {
    title: 'This is the history of every change.',
    text: 'Nothing here can be edited, so you can always see who changed what and when.',
  },
  '/app/service-panel': {
    title: 'These are the services I need to keep watch.',
    text: 'Green means healthy. If one is down, it is listed first with what to do.',
  },
  '/app/settings': {
    title: 'Your own preferences.',
    text: 'These only change AthenaSec for you.',
  },
  '/app/profile': {
    title: 'This is your account.',
    text: 'Check your details and how you sign in.',
  },
}
