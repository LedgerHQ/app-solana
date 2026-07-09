from pathlib import Path

from ragger.navigator import Navigator, NavIns, NavInsID, NavigateWithScenario
from ragger.firmware import Firmware
from ragger.backend import BackendInterface

# Ticks allowed for a refusal screen to come up, well above the few the application needs
REFUSAL_SCREEN_TICKS = 30
# The application names the refused item, transactions and offchain messages share this flow
REFUSAL_SCREEN_TEXT = "(Transaction|Message) rejected"
# Switches the settings menu shows on a Nano, one per page. Transaction Check is not one of
# them, the application builds it for wallet screens only.
NANO_SETTINGS_SWITCHES = 4
# Position of the destination value on the second review page of a token transfer
TOKEN_DESTINATION_VALUE_POSITIONS = {
    Firmware.STAX: (200, 240),
    Firmware.FLEX: (240, 240),
    Firmware.APEX_P: (150, 160),
}
# Position of the "More" button under a value too long for its review page
REVIEW_MORE_BUTTON_POSITIONS = {
    Firmware.STAX: (200, 415),
    Firmware.FLEX: (240, 362),
    Firmware.APEX_P: (150, 250),
}

class NavigationHelper:
    def __init__(self, backend: BackendInterface, navigator: Navigator, scenario_navigator: NavigateWithScenario, test_name: str, root_pytest_dir: str):
        self._backend = backend
        self._navigator = navigator
        self._scenario_navigator = scenario_navigator
        self._test_name = test_name
        self._test_name_suffix = ""
        self._root_pytest_dir = root_pytest_dir

    @property
    def test_name(self) -> str:
        return self._test_name

    @test_name.setter
    def test_name(self, test_name: str):
        self._test_name = test_name

    @property
    def snapshots_dir_name(self) -> str:
        return self._test_name + self._test_name_suffix

    def set_test_name_suffix(self, suffix: str):
        self._test_name_suffix = suffix

    def open_token_destination_alias_and_approve(self):
        """Opens the page of the other destination address, goes back to the first review page, then approves"""
        if self._backend.firmware.is_nano:
            alias_nav = [NavInsID.RIGHT_CLICK,
                         NavInsID.RIGHT_CLICK,
                         NavInsID.BOTH_CLICK,
                         NavInsID.RIGHT_CLICK,
                         NavInsID.BOTH_CLICK,
                         NavInsID.LEFT_CLICK,
                         NavInsID.LEFT_CLICK]
            navigate_instruction = NavInsID.RIGHT_CLICK
            approve_validation_instructions = [NavInsID.BOTH_CLICK]
            approve_pattern = "^Sign transaction$"
        else:
            alias_nav = [NavInsID.SWIPE_CENTER_TO_LEFT,
                         NavIns(NavInsID.TOUCH, TOKEN_DESTINATION_VALUE_POSITIONS[self._backend.firmware]),
                         NavInsID.USE_CASE_VIEW_DETAILS_EXIT,
                         NavInsID.SWIPE_CENTER_TO_RIGHT]
            navigate_instruction = NavInsID.SWIPE_CENTER_TO_LEFT
            approve_validation_instructions = [NavInsID.USE_CASE_REVIEW_CONFIRM]
            approve_pattern = "^Hold to sign$"
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self.snapshots_dir_name + "_alias",
                                             alias_nav)
        # The alias navigation ends on a still screen, so the approval starts without a screen change
        self._navigator.navigate_until_text_and_compare(navigate_instruction=navigate_instruction,
                                                        validation_instructions=approve_validation_instructions,
                                                        text=approve_pattern,
                                                        path=self._root_pytest_dir,
                                                        test_case_name=self.snapshots_dir_name,
                                                        screen_change_before_first_instruction=False)

    def open_value_details_and_approve(self, review_swipes: int, last_details_text: str):
        """Opens the details of a long review value, reads them to the page that shows last_details_text, goes back to the review, then approves"""
        open_details_nav = [NavInsID.SWIPE_CENTER_TO_LEFT] * review_swipes
        open_details_nav.append(NavIns(NavInsID.TOUCH, REVIEW_MORE_BUTTON_POSITIONS[self._backend.firmware]))
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self.snapshots_dir_name + "_details",
                                             open_details_nav)
        # The first details page is already on screen, its snapshot index follows the opening steps
        self._navigator.navigate_until_text_and_compare(navigate_instruction=NavInsID.USE_CASE_VIEW_DETAILS_NEXT,
                                                        validation_instructions=[NavInsID.USE_CASE_VIEW_DETAILS_EXIT],
                                                        text=last_details_text,
                                                        path=self._root_pytest_dir,
                                                        test_case_name=self.snapshots_dir_name + "_details",
                                                        screen_change_before_first_instruction=False,
                                                        snap_start_idx=len(open_details_nav))
        self._navigator.navigate_until_text_and_compare(navigate_instruction=NavInsID.SWIPE_CENTER_TO_LEFT,
                                                        validation_instructions=[NavInsID.USE_CASE_REVIEW_CONFIRM],
                                                        text="^Hold to sign$",
                                                        path=self._root_pytest_dir,
                                                        test_case_name=self.snapshots_dir_name,
                                                        screen_change_before_first_instruction=False)

    def navigate_with_warning_and_accept(self, nb_warnings: int = 1):
        if self._backend.firmware.is_nano:
            navigate_instruction = NavInsID.RIGHT_CLICK
            warning_validation_instructions = [NavInsID.BOTH_CLICK]
            approve_validation_instructions = [NavInsID.BOTH_CLICK]
            approve_pattern = "^Sign transaction$"
        else:
            navigate_instruction = NavInsID.SWIPE_CENTER_TO_LEFT
            warning_validation_instructions = [NavInsID.USE_CASE_ADDRESS_CONFIRMATION_CANCEL]
            approve_validation_instructions = [NavInsID.USE_CASE_REVIEW_CONFIRM]
            approve_pattern = "^Hold to sign$"

        for warning_index in range(nb_warnings):
            if warning_index == 0:
                warning_dir_name = self.snapshots_dir_name + "_warning"
            else:
                warning_dir_name = self.snapshots_dir_name + f"_warning_{warning_index + 1}"
            # A warning after the first one is already on screen when the previous one is dismissed
            self._navigator.navigate_until_text_and_compare(navigate_instruction=navigate_instruction,
                                                            validation_instructions=warning_validation_instructions,
                                                            text="^Continue anyway$",
                                                            path=self._root_pytest_dir,
                                                            test_case_name=warning_dir_name,
                                                            screen_change_before_first_instruction=(warning_index == 0))
        # Approve review
        self._navigator.navigate_until_text_and_compare(navigate_instruction=navigate_instruction,
                                                        validation_instructions=approve_validation_instructions,
                                                        text=approve_pattern,
                                                        path=self._root_pytest_dir,
                                                        test_case_name=self.snapshots_dir_name + "_review",
                                                        screen_change_before_first_instruction=False)


    def navigate_with_warning_and_reject(self):
        if self._backend.firmware.is_nano:
            navigate_instruction = NavInsID.RIGHT_CLICK
            validation_instructions = [NavInsID.BOTH_CLICK]
            reject_pattern = "^Back to safety$"
        else:
            navigate_instruction = NavInsID.SWIPE_CENTER_TO_LEFT
            # Accept warning == reject tx
            validation_instructions = [NavInsID.USE_CASE_ADDRESS_CONFIRMATION_CONFIRM]
            reject_pattern = "^Continue anyway$"

        self._navigator.navigate_until_text_and_compare(navigate_instruction=navigate_instruction,
                                                        validation_instructions=validation_instructions,
                                                        text=reject_pattern,
                                                        path=self._root_pytest_dir,
                                                        test_case_name=self.snapshots_dir_name + "_warning")

    def navigate_with_blind_signing_and_accept(self, is_offchain_message: bool = False):
        if self._backend.device.is_nano:
            navigate_instruction = NavInsID.RIGHT_CLICK
            warning_validation_instructions = [NavInsID.BOTH_CLICK]
            warning_pattern = "^Blind signing ahead$"
            approve_validation_instructions = [NavInsID.BOTH_CLICK]
            approve_pattern = "Accept risk"
        else:
            navigate_instruction = NavInsID.SWIPE_CENTER_TO_LEFT
            warning_validation_instructions = [NavInsID.USE_CASE_CHOICE_REJECT]
            # Only transaction reviews carry the gated signing warning
            if is_offchain_message:
                warning_pattern = "^Continue anyway$"
            else:
                warning_pattern = "^Accept risk and continue$"
            approve_validation_instructions = [NavInsID.USE_CASE_REVIEW_CONFIRM]
            approve_pattern = "^Hold to sign$"

        self._navigator.navigate_until_text_and_compare(navigate_instruction=None,
                                                        validation_instructions=warning_validation_instructions,
                                                        text=warning_pattern,
                                                        path=self._root_pytest_dir,
                                                        test_case_name=self._test_name + "_choice")
        self._navigator.navigate_until_text_and_compare(navigate_instruction=navigate_instruction,
                                                        validation_instructions=approve_validation_instructions,
                                                        text=approve_pattern,
                                                        path=self._root_pytest_dir,
                                                        test_case_name=self._test_name + "_review",
                                                        screen_change_before_first_instruction=False)

    # Compares the refusal screen as snapshot `snap_index` of the `_choice` directory
    def _compare_refusal_screen(self, snap_index: int):
        self._backend.pause_ticker()
        try:
            # Ragger raises the refusal response before the tick that draws the refusal screen, so a
            # navigator snapshot misses that screen on the devices that need the tick. Send the
            # ticks here to get the same screens on every device.
            for _ in range(REFUSAL_SCREEN_TICKS):
                if self._backend.compare_screen_with_text(REFUSAL_SCREEN_TEXT):
                    break
                self._backend.send_tick()
            else:
                raise AssertionError("The refusal screen never came up")

            self._navigator.navigate_and_compare(self._root_pytest_dir,
                                                 self._test_name + "_choice",
                                                 [],
                                                 screen_change_before_first_instruction=False,
                                                 snap_start_idx=snap_index)
        finally:
            self._backend.resume_ticker()

    def navigate_with_blind_signing_and_reject(self):
        if self._backend.device.is_nano:
            # The warning screen carries no reject option, one click reaches it
            instructions = [NavInsID.RIGHT_CLICK, NavInsID.BOTH_CLICK]
        else:
            # The warning screen carries the reject button
            instructions = [NavInsID.USE_CASE_CHOICE_CONFIRM]

        # The last instruction refuses the transaction, so it takes no snapshot of its own
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self._test_name + "_choice",
                                             instructions,
                                             screen_change_after_last_instruction=False)
        self._compare_refusal_screen(len(instructions))

    def _enable_nano_option_n(self, n):
        # initial: go to settings
        seq = [NavInsID.RIGHT_CLICK, NavInsID.BOTH_CLICK]
        # move to option n (n-1 right clicks)
        seq += [NavInsID.RIGHT_CLICK] * (n - 1)
        # enable
        seq += [NavInsID.BOTH_CLICK]
        # go back to "back" screen, which comes after the last switch
        seq += [NavInsID.RIGHT_CLICK] * (NANO_SETTINGS_SWITCHES + 1 - n)
        # back to main menu
        seq += [NavInsID.BOTH_CLICK]
        # back to dashboard
        seq += [NavInsID.LEFT_CLICK]
        return seq

    def enable_blind_signing(self, suffix: str = ""):
        # Blind signing is the 2nd switch on the first settings page, right
        # after Transaction Check (which is highlighted first, like the ETH app).
        # Transaction Check has a multi-line subtext, so its row is tall and
        # pushes Blind signing well below a normal slot-2 position.
        # On Nano there is no Transaction Check, so Blind signing stays first.
        if self._backend.firmware.is_nano:
            nav = self._enable_nano_option_n(1)
        else:
            if self._backend.firmware is Firmware.APEX_P:
                coordinates = (263,235)
            elif self._backend.firmware is Firmware.STAX:
                coordinates = (348,335)
            else:
                coordinates = (348,350)
            nav = [NavInsID.USE_CASE_HOME_SETTINGS,
                   NavIns(NavInsID.TOUCH, coordinates),
                   NavInsID.USE_CASE_SETTINGS_MULTI_PAGE_EXIT]
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self._test_name + "_enable_bs" + suffix,
                                             nav,
                                             screen_change_before_first_instruction=False)

    def enable_short_public_key(self, suffix: str = ""):
        # Transaction Check and Blind signing are highlighted on the first page.
        # Stax fits 3 switches per page, so Public key length is still on page 1
        # (slot 3); Flex/Apex fit 2 per page, so it is on page 2 (slot 1).
        if self._backend.firmware.is_nano:
            nav = self._enable_nano_option_n(2)
        elif self._backend.firmware is Firmware.STAX:
            nav = [NavInsID.USE_CASE_HOME_SETTINGS,
                   NavIns(NavInsID.TOUCH, (348,480)),
                   NavInsID.USE_CASE_SETTINGS_MULTI_PAGE_EXIT]
        else:
            if self._backend.firmware is Firmware.APEX_P:
                coordinates = (263,95)
            else:
                coordinates = (348,132)
            nav = [NavInsID.USE_CASE_HOME_SETTINGS,
                   NavInsID.USE_CASE_SETTINGS_NEXT,
                   NavIns(NavInsID.TOUCH, coordinates),
                   NavInsID.USE_CASE_SETTINGS_MULTI_PAGE_EXIT]
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self._test_name + "_enable_spk" + suffix,
                                             nav,
                                             screen_change_before_first_instruction=False)

    def enable_expert_mode(self, suffix: str = ""):
        # Display mode is on the 2nd settings page (after Transaction Check,
        # Blind signing, and — on Stax only — Public key length).
        if self._backend.firmware.is_nano:
            nav = self._enable_nano_option_n(3)
        elif self._backend.firmware is Firmware.STAX:
            nav = [NavInsID.USE_CASE_HOME_SETTINGS,
                   NavInsID.USE_CASE_SETTINGS_NEXT,
                   NavIns(NavInsID.TOUCH, (348,132)),
                   NavInsID.USE_CASE_SETTINGS_MULTI_PAGE_EXIT]
        else:
            if self._backend.firmware is Firmware.APEX_P:
                coordinates = (263,193)
            else:
                coordinates = (348,251)
            nav = [NavInsID.USE_CASE_HOME_SETTINGS,
                   NavInsID.USE_CASE_SETTINGS_NEXT,
                   NavIns(NavInsID.TOUCH, coordinates),
                   NavInsID.USE_CASE_SETTINGS_MULTI_PAGE_EXIT]
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self._test_name + "_enable_em" + suffix,
                                             nav,
                                             screen_change_before_first_instruction=False)

    def enable_full_instruction_display(self, suffix: str = ""):
        if self._backend.firmware.is_nano:
            nav = self._enable_nano_option_n(4)
        elif self._backend.firmware is Firmware.STAX:
            nav = [NavInsID.USE_CASE_HOME_SETTINGS,
                   NavInsID.USE_CASE_SETTINGS_NEXT,
                   NavIns(NavInsID.TOUCH, (348,251)),
                   NavInsID.USE_CASE_SETTINGS_MULTI_PAGE_EXIT]
        else:
            if self._backend.firmware is Firmware.APEX_P:
                coordinates = (263,95)
            else:
                coordinates = (348,132)
            nav = [NavInsID.USE_CASE_HOME_SETTINGS,
                   NavInsID.USE_CASE_SETTINGS_NEXT,
                   NavInsID.USE_CASE_SETTINGS_NEXT,
                   NavIns(NavInsID.TOUCH, coordinates),
                   NavInsID.USE_CASE_SETTINGS_MULTI_PAGE_EXIT]
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self._test_name + "_enable_fid" + suffix,
                                             nav,
                                             screen_change_before_first_instruction=False)

    def enable_transaction_check(self, has_opt_in_modal: bool = True, suffix: str = ""):
        # Transaction Check is the 1st switch on the first settings page,
        # before Blind signing (highlighted on page 1, like the ETH app).
        if self._backend.firmware.is_nano:
            raise NotImplementedError("Transaction Check setting is not available on Nano devices")

        if self._backend.firmware is Firmware.APEX_P:
            coordinates = (263,95)
        else:
            coordinates = (348,132)
        nav = [NavInsID.USE_CASE_HOME_SETTINGS,
               NavIns(NavInsID.TOUCH, coordinates)]

        if has_opt_in_modal:
            # Opt-in consent screen appears on first toggle —
            # tap "Yes, enable" then dismiss the success status
            nav += [NavInsID.USE_CASE_CHOICE_CONFIRM,
                    NavInsID.USE_CASE_STATUS_DISMISS]

        # Exit settings
        nav += [NavInsID.USE_CASE_SETTINGS_MULTI_PAGE_EXIT]

        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self._test_name + "_enable_tc" + suffix,
                                             nav,
                                             screen_change_before_first_instruction=False)

    def _choice_action(self, choice):
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self._test_name,
                                             [choice])

    def accept_choice(self):
        self._choice_action(NavInsID.USE_CASE_CHOICE_CONFIRM)

    def reject_choice(self):
        self._choice_action(NavInsID.USE_CASE_CHOICE_REJECT)

    # Dismiss the initial warning page, then approve a review that ends on a spinner.
    # Ragger has no scenario that combines a warning page and a post validation spinner.
    # The warning sub-directory matches the path the ragger scenarios build.
    def dismiss_warning_and_approve_with_spinner(self, spinner_text: str):
        if self._backend.firmware.is_nano:
            raise NotImplementedError("Transaction Check warnings are not shown on Nano devices")
        self._navigator.navigate_and_compare(self._root_pytest_dir,
                                             self.snapshots_dir_name + "/warning",
                                             [NavInsID.USE_CASE_CHOICE_REJECT],
                                             screen_change_after_last_instruction=False)
        self._scenario_navigator.review_approve_with_spinner(spinner_text=spinner_text,
                                                             path=self._root_pytest_dir,
                                                             test_name=self.snapshots_dir_name)
