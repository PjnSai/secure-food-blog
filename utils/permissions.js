// What each role can and cannot do. Shown to admins on every user's page
// and on the About page, so the rules are visible rather than hidden.
export const ROLE_PERMISSIONS = {
  member: {
    label: "Member",
    can: [
      "Browse, search and read recipes",
      "Create, edit and delete their own recipes",
      "Comment, and delete their own comments",
      "Remove comments left on their own recipes",
      "Follow, unfollow, block and unblock other cooks",
      "Report recipes, comments and users",
      "Change their password, turn on an authenticator app, sign out other devices",
      "Ask for their account to be deleted",
    ],
    cannot: [
      "Edit or delete anyone else's recipes or comments",
      "See other people's email addresses",
      "See reports, the audit log or the admin area",
    ],
  },
  admin: {
    label: "Admin",
    can: [
      "Everything a member can do",
      "Review reports and hide, restore or delete any recipe or comment",
      "Suspend (1-30 days), ban and reinstate members",
      "Delete member accounts (including handling deletion requests)",
      "View the user list (emails are masked) and the audit log",
      "Request or approve admin changes (see major actions)",
    ],
    cannot: [
      "Edit other people's recipes or comments (only hide or delete them)",
      "See anyone's full email address or password",
      "Change or delete audit log entries",
      "Approve their own major-action request",
      "Suspend, ban or delete another admin without the admin process",
    ],
  },
};

export const MAJOR_ACTIONS = {
  grant_admin: "Make this person an admin",
  revoke_admin: "Remove admin role",
  delete_admin: "Delete an admin's account",
};
