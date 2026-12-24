"""All named browser cases and their fixture catalog."""
from fixture_catalog import FIXTURES
from cases_reports import CASES as reports
from cases_sessions import CASES as sessions
from cases_spend import CASES as spend
from cases_policy import CASES as policy
from cases_worktrees import CASES as worktrees
from cases_review_results import CASES as review_results
from cases_expected_removal import CASES as expected_removal
from cases_policy_health import CASES as policy_health
from cases_protection_context import CASES as protection_context
from cases_worktree_selection import CASES as worktree_selection
from cases_flag_recovery import CASES as flag_recovery
from cases_attention_stability import CASES as attention_stability
from cases_worktree_layout import CASES as worktree_layout
from cases_console_density import CASES as console_density
from cases_overview_layout import CASES as overview_layout
from cases_incident_cards import CASES as incident_cards
from cases_frontend_bounds import CASES as frontend_bounds
from cases_egress_expectation import CASES as egress_expectation
from cases_masthead_toggle import CASES as masthead_toggle
from cases_live_queue import CASES as live_queue
from cases_nav_ia import CASES as nav_ia
from cases_palette_notifications import CASES as palette_notifications

CASES = (*reports, *sessions, *spend, *policy, *worktrees, *review_results, *expected_removal, *policy_health,
         *protection_context, *worktree_selection, *flag_recovery, *attention_stability, *worktree_layout, *console_density, *overview_layout, *incident_cards, *frontend_bounds, *egress_expectation, *masthead_toggle, *live_queue, *nav_ia, *palette_notifications)
