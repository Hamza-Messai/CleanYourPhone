//! GPUI desktop presentation layer.
//!
//! This crate renders application-owned confirmation data. It does not authenticate users,
//! mint trust evidence, record approvals, or execute Android operations.

use clean_your_phone_app::{analysis::CleanupPlanItem, trust::TrustedConfirmationView};
use gpui_kit::component::label::Label;
use gpui_kit::*;

const PRODUCT_NAME: &str = "CleanYourPhone";
const SHELL_NOTICE: &str = "Desktop shell foundation — no device actions are available.";

pub struct DesktopShell;

impl Render for DesktopShell {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .p_6()
            .gap_3()
            .child(Label::new(PRODUCT_NAME))
            .child(Label::new("Desktop workspace"))
            .child(Label::new(SHELL_NOTICE))
            .child(Label::new(
                "The trusted review component is available to application-owned wiring. Authentication, approval, and execution are not connected.",
            ))
    }
}

/// Read-only presentation of the exact immutable plan view created by the application layer.
///
/// The component deliberately has no Confirm action and cannot create a receipt or approval.
/// It is a rendering surface only; PR #78 is responsible for trusted coordinator integration.
pub struct ConfirmationReview {
    view: TrustedConfirmationView,
}

impl ConfirmationReview {
    pub fn new(view: TrustedConfirmationView) -> Self {
        Self { view }
    }
}

impl Render for ConfirmationReview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let digest = self.view.plan_digest_sha256().to_owned();
        let device = self.view.device_id().as_str().to_owned();
        let executable = self.view.is_executable();
        let item_count = self.view.items().len();

        div()
            .flex()
            .flex_col()
            .size_full()
            .p_6()
            .gap_3()
            .child(Label::new("Review proposed cleanup plan"))
            .child(Label::new(format!("Selected device: {device}")))
            .child(Label::new(format!("Plan SHA-256: {digest}")))
            .child(Label::new(format!(
                "Proposed package operations: {item_count}"
            )))
            .child(Label::new(format!("Plan executable: {executable}")))
            .child(Label::new(
                "This screen displays a proposal only. Viewing it does not approve or execute it.",
            ))
            .children(self.view.items().iter().map(render_plan_item))
    }
}

fn render_plan_item(item: &CleanupPlanItem) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .p_3()
        .gap_2()
        .child(Label::new(format!("Package: {}", item.package_name)))
        .child(Label::new(format!(
            "Proposed action: {:?}",
            item.proposed_action
        )))
        .child(Label::new(format!(
            "Classification: {:?}",
            item.classification
        )))
        .child(Label::new(format!("Risk: {:?}", item.risk)))
        .child(Label::new(format!("Confidence: {}%", item.confidence)))
        .child(Label::new(format!("Rationale: {}", item.explanation)))
        .child(Label::new(format!(
            "Preconditions: {:?}",
            item.preconditions
        )))
        .child(Label::new(format!(
            "Policy decision: {:?}",
            item.policy_decision
        )))
        .child(Label::new(format!(
            "Evidence references: {:?}",
            item.evidence
        )))
        .child(Label::new(format!(
            "Requires separate user approval: {}",
            item.requires_user_approval
        )))
}
