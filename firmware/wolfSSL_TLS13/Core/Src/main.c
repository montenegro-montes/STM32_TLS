/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file           : main.c
  * @brief          : Main program body
  ******************************************************************************
  * @attention
  *
  * Copyright (c) 2026 STMicroelectronics.
  * All rights reserved.
  *
  * This software is licensed under terms that can be found in the LICENSE file
  * in the root directory of this software component.
  * If no LICENSE file comes with this software, it is provided AS-IS.
  *
  ******************************************************************************
  */
/* USER CODE END Header */
/* Includes ------------------------------------------------------------------*/
#include "main.h"
/* Private includes ----------------------------------------------------------*/
/* USER CODE BEGIN Includes */
#include "crypto_tests.h"
#include "crypto_bench.h"
#include "lab_tls_client.h"
#include "test_tls_verification.h"
#include "uart_tls_io.h"
#include "test_tls_hybrid.h"
#include "test_mtc_merkle.h"
#include "test_mtc_codec.h"
#include "test_mtc_auth.h"
#include "test_mtc_credential.h"
#include "test_mtc_tls.h"
#include "test_mtc_landmark.h"
#include "test_mtc_landmark_credential.h"
#include "test_mtc_tls_landmark.h"
#include "mtc_network_client.h"
#include "lab_trace.h"
#include "lab_runtime.h"
#include "tau_bench.h"
#include "tau_irq_probe.h"
/* USER CODE END Includes */
/* Private typedef -----------------------------------------------------------*/
/* USER CODE BEGIN PTD */
/* USER CODE END PTD */
/* Private define ------------------------------------------------------------*/
/* USER CODE BEGIN PD */
/* 16 = local Landmark unavailable, direct Standalone network selection;
 * 14 = persistent UART campaigns and legacy selections; no debugger required.
 * 13 = landmark MTC TLS network;
 * 12 = offline landmark TLS adapter;
 * 11 = offline complete landmark credential;
 * 10 = offline landmark store/membership;
 * 9 = standalone MTC TLS network; 8 = offline TLS adapter contract;
 * 7 = offline standalone credential; 6 = offline MTC CA/cosignatures;
 * 5 = offline MTC codec;
 * 4 = offline MTC Merkle;
 * 3 = hybrid TLS;
 * 2 = X.509 cases;
 * 1 = classical TLS; 0 = existing crypto tests and UART echo. */
#ifndef LAB_RUN_TLS13
#define LAB_RUN_TLS13 14
#endif
/* MB1312 default X2 LSE crystal; set to 0 to reproduce the unreferenced baseline. */
#ifndef LAB_USE_LSE_MSI_REFERENCE
#define LAB_USE_LSE_MSI_REFERENCE 1
#endif
/* USER CODE END PD */
/* Private macro -------------------------------------------------------------*/
/* USER CODE BEGIN PM */
/* USER CODE END PM */
/* Private variables ---------------------------------------------------------*/
UART_HandleTypeDef hlpuart1;
RNG_HandleTypeDef hrng;
/* USER CODE BEGIN PV */
/* Test variables are defined in the crypto_tests modules; declared in the header. */
extern UartTlsIo lab_uart;
volatile int lab_trace_report_result = -999;
volatile int lab_clock_reference_result = -999;
/* USER CODE END PV */
/* Private function prototypes -----------------------------------------------*/
void SystemClock_Config(void);
static void MX_GPIO_Init(void);
static void MX_RNG_Init(void);
static void MX_LPUART1_UART_Init(void);
/* USER CODE BEGIN PFP */
static void Lab_ClockReference_Init(void);
/* USER CODE END PFP */
/* Private user code ---------------------------------------------------------*/
/* USER CODE BEGIN 0 */
/* DWT benchmark helpers moved to test_sha256.c. */
#if defined(LAB_TAU_IRQ_GPIO) || defined(LAB_TAU_PROCESS_GPIO)
/* PC8 = IRQ handler; PC9 = AEAD decrypt or HashRaw scope. */
static void Tau_IrqGpio_Init(void)
{
  GPIO_InitTypeDef config = {0};
  __HAL_RCC_GPIOC_CLK_ENABLE();
#ifdef LAB_TAU_IRQ_GPIO
  HAL_GPIO_WritePin(GPIOC, GPIO_PIN_8, GPIO_PIN_RESET);
  config.Pin = GPIO_PIN_8;
#endif
#ifdef LAB_TAU_PROCESS_GPIO
  HAL_GPIO_WritePin(GPIOC, GPIO_PIN_9, GPIO_PIN_RESET);
  config.Pin |= GPIO_PIN_9;
#endif
  config.Mode = GPIO_MODE_OUTPUT_PP;
  config.Pull = GPIO_NOPULL;
  config.Speed = GPIO_SPEED_FREQ_VERY_HIGH;
  HAL_GPIO_Init(GPIOC, &config);
}
#endif
static void finish_network_trace(uint8_t mode, uint8_t group, uint8_t scenario,
                                 uint8_t passed, int32_t result)
{
  uint32_t checks = 0;
  uint64_t serial = 0;
  uint8_t signer_mask = 0;
  if (mode == 9u || mode == 13u || mode == 16u || mode == 17u || mode == 18u ||
      mode == 19u || mode == 20u) {
    if (mtc_net_credential_ok) checks |= LAB_CHECK_CREDENTIAL;
    if (mtc_net_native_certverify_ok) checks |= LAB_CHECK_CERT_VERIFY;
    if (mtc_net_native_finished_state_ok) checks |= LAB_CHECK_FINISHED;
    if (mtc_net_group_ok) checks |= LAB_CHECK_GROUP;
    if (mtc_net_application_ok) checks |= LAB_CHECK_APPLICATION;
    if (mtc_net_close_ok) checks |= LAB_CHECK_CLOSE;
    if (mtc_net_cleanup_ok) checks |= LAB_CHECK_CLEANUP;
    if (mtc_net_offered) checks |= LAB_CHECK_OFFERED;
    if (mtc_net_available) checks |= LAB_CHECK_AVAILABLE;
    if (mtc_net_handshake_ok) checks |= LAB_CHECK_HANDSHAKE;
    serial = mtc_net_serial;
    signer_mask = (uint8_t)mtc_net_signer_mask;
  }
  lab_trace_mark(LAB_EV_RUN_END);
  lab_trace_report_result = lab_trace_report(&hlpuart1, &lab_uart,
                                             mode, group, scenario, passed, result,
                                             checks, serial, signer_mask,
                                             mtc_net_landmark_store_result);
}
/* USER CODE END 0 */
/**
  * @brief  The application entry point.
  * @retval int
  */
int main(void)
{
  /* USER CODE BEGIN 1 */
	tls_verify_case = TLS_VERIFY_VALID;
  /* USER CODE END 1 */
  /* MCU Configuration--------------------------------------------------------*/
  /* Reset of all peripherals, Initializes the Flash interface and the Systick. */
  HAL_Init();
  /* USER CODE BEGIN Init */
  /* USER CODE END Init */
  /* Configure the system clock */
  SystemClock_Config();
  /* USER CODE BEGIN SysInit */
  Lab_ClockReference_Init();
  /* USER CODE END SysInit */
  /* Initialize all configured peripherals */
  MX_GPIO_Init();
#if defined(LAB_TAU_IRQ_GPIO) || defined(LAB_TAU_PROCESS_GPIO)
  Tau_IrqGpio_Init();
#endif
  MX_RNG_Init();
  MX_LPUART1_UART_Init();
#ifdef LAB_TAU_IRQ_PROBE
  /* One startup calibration; no synthetic interrupt during a TLS attempt. */
  tau_irq_overhead_measure();
#endif
  /* USER CODE BEGIN 2 */
#if LAB_RUN_TLS13 == 21
  /* Separate CPU-only benchmark. CSV is sent after all timed operations. */
  volatile int tau_result = tau_bench_run(&hlpuart1);
  (void)tau_result;
  __NOP();
#elif LAB_RUN_TLS13 == 16
  lab_trace_begin();
  HAL_NVIC_SetPriority(LPUART1_IRQn, 5, 0);
  HAL_NVIC_EnableIRQ(LPUART1_IRQn);
  (void)mtc_network_landmark_unavailable_fixture_run(&hlpuart1, MTC_NETWORK_X25519_HYBRID);
  finish_network_trace(16u, (uint8_t)mtc_net_group_profile, 255u,
                       (uint8_t)(mtc_net_done && mtc_net_passed), mtc_net_result);
  __NOP(); /* Inspect mtc_net_landmark_unavailable and Standalone verifier. */
#elif LAB_RUN_TLS13 == 15
  /* Separate MCU-only primitive benchmark. The TLS campaign stays mode 14. */
  (void)lab_crypto_bench_run(&hlpuart1);
#elif LAB_RUN_TLS13 == 14
  HAL_NVIC_SetPriority(LPUART1_IRQn, 5, 0);
  HAL_NVIC_EnableIRQ(LPUART1_IRQn);
  for (;;) {
    (void)lab_runtime_run(&hlpuart1, finish_network_trace);
    /* Completed campaigns and legacy selections return to the same framed menu. */
    HAL_Delay(10u);
  }
#elif LAB_RUN_TLS13 == 13
  lab_trace_begin();
  HAL_NVIC_SetPriority(LPUART1_IRQn, 5, 0);
  HAL_NVIC_EnableIRQ(LPUART1_IRQn);
  (void)mtc_network_landmark_fixture_run(&hlpuart1, MTC_NETWORK_HYBRID); //MTC_NETWORK_HYBRID, MTC_NETWORK_P256
  finish_network_trace(13u, (uint8_t)mtc_net_group_profile, 255u,
                       (uint8_t)(mtc_net_done && mtc_net_passed), mtc_net_result);
  __NOP(); /* Breakpoint: inspect mtc_net_* and landmark store result. */
#elif LAB_RUN_TLS13 == 12
  (void)test_mtc_tls_landmark_run();
  __NOP(); /* Breakpoint: inspect mtc_tl_*; offline contract, no handshake. */
#elif LAB_RUN_TLS13 == 11
  (void)test_mtc_landmark_credential_run();
  __NOP(); /* Breakpoint: inspect mtc_lc_*; credential only, no TLS handshake. */
#elif LAB_RUN_TLS13 == 10
  (void)test_mtc_landmark_run();
  __NOP(); /* Breakpoint: inspect mtc_lm_*; no landmark certificate/TLS verdict. */
#elif LAB_RUN_TLS13 == 9
  lab_trace_begin();
  HAL_NVIC_SetPriority(LPUART1_IRQn, 5, 0);
  HAL_NVIC_EnableIRQ(LPUART1_IRQn);
  (void)mtc_network_fixture_run(&hlpuart1, MTC_NETWORK_HYBRID); //MTC_NETWORK_HYBRID, MTC_NETWORK_P256
  finish_network_trace(9u, (uint8_t)mtc_net_group_profile, 255u,
                       (uint8_t)(mtc_net_done && mtc_net_passed), mtc_net_result);
  __NOP(); /* Breakpoint: inspect mtc_net_* after the real TLS exchange. */
#elif LAB_RUN_TLS13 == 8
  (void)test_mtc_tls_run();
  __NOP(); /* Breakpoint: adapter contract only, no TLS handshake. */
#elif LAB_RUN_TLS13 == 7
  (void)test_mtc_credential_run();
  __NOP(); /* Breakpoint: inspect mtc_cred_* and earlier regression results. */
#elif LAB_RUN_TLS13 == 6
  (void)test_mtc_auth_run();
  __NOP(); /* Breakpoint: inspect mtc_auth_*, mtc_codec_* and mtc_selftest_*. */
#elif LAB_RUN_TLS13 == 5
  (void)test_mtc_codec_run();
  __NOP(); /* Breakpoint: inspect mtc_codec_* and mtc_selftest_* variables. */
#elif LAB_RUN_TLS13 == 4
  (void)test_mtc_merkle_run();
  __NOP(); /* Breakpoint: inspect mtc_selftest_* variables. */
#elif LAB_RUN_TLS13 == 3
  lab_trace_begin();
  HAL_NVIC_SetPriority(LPUART1_IRQn, 5, 0);
  HAL_NVIC_EnableIRQ(LPUART1_IRQn);
  (void)tls_hybrid_run(&hlpuart1);
  finish_network_trace(3u, 2u, 255u,
                       (uint8_t)(tls_hybrid_done && tls_hybrid_passed), tls_hybrid_result);
  __NOP(); /* Breakpoint at the end of the hybrid test. */
#elif LAB_RUN_TLS13 == 2
  lab_trace_begin();
  HAL_NVIC_SetPriority(LPUART1_IRQn, 5, 0);
  HAL_NVIC_EnableIRQ(LPUART1_IRQn);
  (void)test_tls_verification_run(&hlpuart1);
  finish_network_trace(2u, 1u, (uint8_t)tls_verify_executed_case,
                       (uint8_t)(tls_verify_done && tls_verify_passed), tls_verify_result);
  __NOP(); /* Breakpoint: inspect tls_verify_* variables. */
#elif LAB_RUN_TLS13 == 1
  lab_trace_begin();
  HAL_NVIC_SetPriority(LPUART1_IRQn, 5, 0);
  HAL_NVIC_EnableIRQ(LPUART1_IRQn);
  (void)lab_tls_run(&hlpuart1);
  finish_network_trace(1u, 1u, 255u,
                       (uint8_t)(lab_tls_done && lab_tls_result == 0), lab_tls_result);
  __NOP(); /* Breakpoint: inspect lab_tls_* variables. */
#else
  static const uint8_t uart_test[] = "STM32 UART OK\r\n";
  volatile HAL_StatusTypeDef uart_status;
  uart_status = HAL_UART_Transmit(
      &hlpuart1,
      (uint8_t *)uart_test,
      sizeof(uart_test) - 1,
      1000
  );
  (void)crypto_tests_run();
  __NOP(); /* Breakpoint: inspect results here. */
#endif
  /* USER CODE END 2 */
  /* Infinite loop */
  /* USER CODE BEGIN WHILE */
  while (1)
  {
    /* USER CODE END WHILE */

    /* USER CODE BEGIN 3 */
#if !LAB_RUN_TLS13
	  uint8_t rx;
	      if (HAL_UART_Receive(&hlpuart1, &rx, 1, 100) == HAL_OK)
	      {
	          HAL_UART_Transmit(
	              &hlpuart1,
	              &rx,
	              1,
	              100
	          );
	      }
#endif

  }
  /* USER CODE END 3 */
}
/**
  * @brief System Clock Configuration
  * @retval None
  */
void SystemClock_Config(void)
{
  RCC_OscInitTypeDef RCC_OscInitStruct = {0};
  RCC_ClkInitTypeDef RCC_ClkInitStruct = {0};
  /** Configure the main internal regulator output voltage
  */
  if (HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1) != HAL_OK)
  {
    Error_Handler();
  }
  /** Initializes the RCC Oscillators according to the specified parameters
  * in the RCC_OscInitTypeDef structure.
  */
  RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI48|RCC_OSCILLATORTYPE_MSI;
  RCC_OscInitStruct.HSI48State = RCC_HSI48_ON;
  RCC_OscInitStruct.MSIState = RCC_MSI_ON;
  RCC_OscInitStruct.MSICalibrationValue = 0;
  RCC_OscInitStruct.MSIClockRange = RCC_MSIRANGE_6;
  RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
  RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_MSI;
  RCC_OscInitStruct.PLL.PLLM = 1;
  RCC_OscInitStruct.PLL.PLLN = 40;
  RCC_OscInitStruct.PLL.PLLP = RCC_PLLP_DIV2;
  RCC_OscInitStruct.PLL.PLLQ = RCC_PLLQ_DIV2;
  RCC_OscInitStruct.PLL.PLLR = RCC_PLLR_DIV2;
  if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK)
  {
    Error_Handler();
  }
  /** Initializes the CPU, AHB and APB buses clocks
  */
  RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK|RCC_CLOCKTYPE_SYSCLK
                              |RCC_CLOCKTYPE_PCLK1|RCC_CLOCKTYPE_PCLK2;
  RCC_ClkInitStruct.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
  RCC_ClkInitStruct.AHBCLKDivider = RCC_SYSCLK_DIV1;
  RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV1;
  RCC_ClkInitStruct.APB2CLKDivider = RCC_HCLK_DIV1;
  if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_3) != HAL_OK)
  {
    Error_Handler();
  }
}
/**
  * @brief LPUART1 Initialization Function
  * @param None
  * @retval None
  */
static void MX_LPUART1_UART_Init(void)
{
  /* USER CODE BEGIN LPUART1_Init 0 */
  /* USER CODE END LPUART1_Init 0 */
  /* USER CODE BEGIN LPUART1_Init 1 */
  /* USER CODE END LPUART1_Init 1 */
  hlpuart1.Instance = LPUART1;
  hlpuart1.Init.BaudRate = 115200;
  hlpuart1.Init.WordLength = UART_WORDLENGTH_8B;
  hlpuart1.Init.StopBits = UART_STOPBITS_1;
  hlpuart1.Init.Parity = UART_PARITY_NONE;
  hlpuart1.Init.Mode = UART_MODE_TX_RX;
  hlpuart1.Init.HwFlowCtl = UART_HWCONTROL_NONE;
  hlpuart1.Init.OneBitSampling = UART_ONE_BIT_SAMPLE_DISABLE;
  hlpuart1.Init.ClockPrescaler = UART_PRESCALER_DIV1;
  hlpuart1.AdvancedInit.AdvFeatureInit = UART_ADVFEATURE_NO_INIT;
  hlpuart1.FifoMode = UART_FIFOMODE_DISABLE;
  if (HAL_UART_Init(&hlpuart1) != HAL_OK)
  {
    Error_Handler();
  }
  if (HAL_UARTEx_SetTxFifoThreshold(&hlpuart1, UART_TXFIFO_THRESHOLD_1_8) != HAL_OK)
  {
    Error_Handler();
  }
  if (HAL_UARTEx_SetRxFifoThreshold(&hlpuart1, UART_RXFIFO_THRESHOLD_1_8) != HAL_OK)
  {
    Error_Handler();
  }
  if (HAL_UARTEx_DisableFifoMode(&hlpuart1) != HAL_OK)
  {
    Error_Handler();
  }
  /* USER CODE BEGIN LPUART1_Init 2 */
  /* USER CODE END LPUART1_Init 2 */
}
/**
  * @brief RNG Initialization Function
  * @param None
  * @retval None
  */
static void MX_RNG_Init(void)
{
  /* USER CODE BEGIN RNG_Init 0 */
  /* USER CODE END RNG_Init 0 */
  /* USER CODE BEGIN RNG_Init 1 */
  /* USER CODE END RNG_Init 1 */
  hrng.Instance = RNG;
  hrng.Init.ClockErrorDetection = RNG_CED_ENABLE;
  if (HAL_RNG_Init(&hrng) != HAL_OK)
  {
    Error_Handler();
  }
  /* USER CODE BEGIN RNG_Init 2 */
  /* USER CODE END RNG_Init 2 */
}
/**
  * @brief GPIO Initialization Function
  * @param None
  * @retval None
  */
static void MX_GPIO_Init(void)
{
  GPIO_InitTypeDef GPIO_InitStruct = {0};
  /* USER CODE BEGIN MX_GPIO_Init_1 */
  /* USER CODE END MX_GPIO_Init_1 */
  /* GPIO Ports Clock Enable */
  __HAL_RCC_GPIOD_CLK_ENABLE();
  __HAL_RCC_GPIOG_CLK_ENABLE();
  HAL_PWREx_EnableVddIO2();
  __HAL_RCC_GPIOA_CLK_ENABLE();
  /*Configure GPIO pins : PD8 PD9 */
  GPIO_InitStruct.Pin = GPIO_PIN_8|GPIO_PIN_9;
  GPIO_InitStruct.Mode = GPIO_MODE_AF_PP;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  GPIO_InitStruct.Speed = GPIO_SPEED_FREQ_VERY_HIGH;
  GPIO_InitStruct.Alternate = GPIO_AF7_USART3;
  HAL_GPIO_Init(GPIOD, &GPIO_InitStruct);
  /*Configure GPIO pins : PD5 PD6 */
  GPIO_InitStruct.Pin = GPIO_PIN_5|GPIO_PIN_6;
  GPIO_InitStruct.Mode = GPIO_MODE_AF_PP;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  GPIO_InitStruct.Speed = GPIO_SPEED_FREQ_VERY_HIGH;
  GPIO_InitStruct.Alternate = GPIO_AF7_USART2;
  HAL_GPIO_Init(GPIOD, &GPIO_InitStruct);
  /* USER CODE BEGIN MX_GPIO_Init_2 */
  /* USER CODE END MX_GPIO_Init_2 */
}
/* USER CODE BEGIN 4 */
uint32_t lab_clock_reference_enabled(void)
{
  return ((__HAL_RCC_GET_FLAG(RCC_FLAG_LSERDY) != RESET) &&
          ((RCC->CR & RCC_CR_MSIPLLEN) != 0u)) ? 1u : 0u;
}

static void Lab_ClockReference_Init(void)
{
  HAL_RCCEx_DisableMSIPLLMode();
  lab_clock_reference_result = 0;
#if LAB_USE_LSE_MSI_REFERENCE
  RCC_OscInitTypeDef reference = {0};
  __HAL_RCC_PWR_CLK_ENABLE();
  HAL_PWR_EnableBkUpAccess();
  /* Do not replace an existing external bypass configuration or reset the
   * backup domain. The default MB1312 uses the on-board X2 crystal. */
  if ((RCC->BDCR & RCC_BDCR_LSEBYP) != 0u) {
    lab_clock_reference_result = -2;
    return;
  }
  if ((RCC->BDCR & RCC_BDCR_LSEON) == 0u)
    __HAL_RCC_LSEDRIVE_CONFIG(RCC_LSEDRIVE_LOW);
  reference.OscillatorType = RCC_OSCILLATORTYPE_LSE;
  reference.LSEState = RCC_LSE_ON;
  if (HAL_RCC_OscConfig(&reference) != HAL_OK) {
    /* The HAL LSE startup timeout is bounded (5 s in this project). Keep
     * UART/TLS usable on the previous MSI clock and report no reference. */
    lab_clock_reference_result = -1;
    return;
  }
  HAL_RCCEx_EnableMSIPLLMode();
  HAL_Delay(1000u); /* Settling allowance, not proof of frequency accuracy. */
  lab_clock_reference_result = lab_clock_reference_enabled() ? 1 : -3;
#endif
}

void HAL_UART_RxCpltCallback(UART_HandleTypeDef* uart)
{
    uart_tls_io_rx_complete(uart);
}
void HAL_UART_ErrorCallback(UART_HandleTypeDef* uart)
{
    uart_tls_io_error(uart);
}

/* USER CODE END 4 */
/**
  * @brief  This function is executed in case of error occurrence.
  * @retval None
  */
void Error_Handler(void)
{
  /* USER CODE BEGIN Error_Handler_Debug */
  /* User can add his own implementation to report the HAL error return state */
  __disable_irq();
  while (1)
  {
  }
  /* USER CODE END Error_Handler_Debug */
}
#ifdef USE_FULL_ASSERT
/**
  * @brief  Reports the name of the source file and the source line number
  *         where the assert_param error has occurred.
  * @param  file: pointer to the source file name
  * @param  line: assert_param error line source number
  * @retval None
  */
void assert_failed(uint8_t *file, uint32_t line)
{
  /* USER CODE BEGIN 6 */
  /* User can add his own implementation to report the file name and line number,
     ex: printf("Wrong parameters value: file %s on line %d\r\n", file, line) */
  /* USER CODE END 6 */
}
#endif /* USE_FULL_ASSERT */
